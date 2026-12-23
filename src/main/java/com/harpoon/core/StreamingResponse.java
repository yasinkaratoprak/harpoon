package com.harpoon.core;

import io.netty.bootstrap.Bootstrap;
import io.netty.buffer.ByteBuf;
import io.netty.channel.*;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioSocketChannel;
import io.netty.handler.codec.http.*;
import io.netty.handler.proxy.ProxyHandler;
import io.netty.util.ReferenceCountUtil;
import java.io.IOException;
import java.util.concurrent.*;

/** Dedicated HTTP/1.1 upstream streaming connection; downstream may be HTTP/1 or an HTTP/2 stream. */
final class StreamingResponse {
    interface Sink { CompletionStage<Void> write(HttpObject object); }
    static CompletableFuture<BodyStore.Stored> send(EventLoopGroup group, ProxyHandler proxy, NetworkControls network, java.util.function.Function<SocketChannel, io.netty.handler.ssl.SslHandler> tlsHandler,
            String host, int port, boolean tls, byte[] wire, int timeoutSeconds, BodyStore.Capture capture, Sink sink) {
        FullHttpRequest request;
        try {
            request = RawHttp.parseRequest(wire);
        } catch (RuntimeException unsendable) { // a rule can break the request line: answered as an error, never connected
            Thread.ofVirtual().name("body-capture-close").start(() -> { try { capture.close(); } catch (IOException ignored) { } });
            return CompletableFuture.failedFuture(unsendable);
        }
        CompletableFuture<BodyStore.Stored> result = new CompletableFuture<>();
        var workers = Executors.newVirtualThreadPerTaskExecutor();
        final class State {
            CompletableFuture<Void> work = CompletableFuture.completedFuture(null);
            CompletableFuture<Void> writes = CompletableFuture.completedFuture(null);
            /** Parts of the last socket read that the client has not taken yet; TLS makes several of one read. */
            int parts;
            boolean terminal, interim;
            /** A close that waits until the parts already read are handled; closing drops them with the pipeline. */
            Runnable close;
            /** Why the upload failed, while parts of a possible early answer are still being handled. */
            Throwable uploadFailure;
            void fail(ChannelHandlerContext ctx, Throwable error) { if (!terminal) { terminal = true; result.completeExceptionally(error); } ctx.close(); }
        }
        State state = new State();
        Bootstrap bootstrap = new Bootstrap().group(group).channelFactory(TargetSocket::new)
            .option(ChannelOption.CONNECT_TIMEOUT_MILLIS, 15000).option(ChannelOption.AUTO_READ, false)
            .option(ChannelOption.RECVBUF_ALLOCATOR, new FixedRecvByteBufAllocator(64 * 1024).maxMessagesPerRead(1))
            .handler(new ChannelInitializer<SocketChannel>() {
                @Override protected void initChannel(SocketChannel ch) {
                    var pipe = ch.pipeline();
                    network.shape(pipe);
                    if (proxy != null) pipe.addLast(proxy);
                    if (tls) {
                        // When the upload has failed, SslHandler cannot answer the target's close_notify either and closes
                        // at once, although the answer came in the same read and is still being stored.
                        pipe.addLast(new ChannelOutboundHandlerAdapter() {
                            @Override public void close(ChannelHandlerContext ctx, ChannelPromise promise) {
                                if (state.parts == 0 || result.isDone()) ctx.close(promise);
                                else state.close = () -> ctx.close(promise);
                            }
                        });
                        var handler = tlsHandler.apply(ch);
                        var parameters = handler.engine().getSSLParameters();
                        parameters.setApplicationProtocols(new String[]{"http/1.1"}); handler.engine().setSSLParameters(parameters);
                        pipe.addLast(handler);
                    }
                    pipe.addLast(new AnswerTimeout(timeoutSeconds));
                    InterimFilter interim = new InterimFilter();
                    pipe.addLast(new ChannelInboundHandlerAdapter() {
                        @Override public void channelRead(ChannelHandlerContext ctx, Object value) {
                            if (!(value instanceof ByteBuf buffer)) { ctx.fireChannelRead(value); return; }
                            if (result.isDone()) { buffer.release(); return; }   // cancelled: its worker may be gone already
                            byte[] read = new byte[buffer.readableBytes()]; buffer.getBytes(buffer.readerIndex(), read);
                            byte[] bytes = interim.accept(read); // recorded without 1xx heads; the client side skips them below
                            // At most one 64 KiB socket read is in flight. Disk and client flush both gate the next read.
                            // A storage error only drops the spool: the client still gets every byte.
                            // One chain, so that a part is passed on only after the part before it.
                            state.parts++;
                            state.work = state.work.thenRunAsync(() -> capture.appendOrAbandon(bytes), workers).handleAsync((ignored, error) -> {
                                if (error != null || result.isDone()) { buffer.release(); if (error != null) state.fail(ctx, error); return null; }
                                ctx.fireChannelRead(buffer);
                                state.writes.whenComplete((sent, failure) -> ctx.executor().execute(() -> {
                                    if (failure != null) state.fail(ctx, failure);
                                    else if (--state.parts > 0) return;
                                    else if (state.uploadFailure != null && !state.terminal) state.fail(ctx, state.uploadFailure);
                                    else if (state.close != null) state.close.run();
                                    else if (!state.terminal && !result.isDone()) ctx.read();
                                }));
                                return null;
                            }, ctx.executor());
                        }
                    });
                    pipe.addLast(new RawRequestTarget());
                    pipe.addLast(new HttpClientCodec(RawHttp.responseDecoderConfig(64 * 1024), false, false));
                    pipe.addLast(new SimpleChannelInboundHandler<HttpObject>() {
                        @Override protected void channelRead0(ChannelHandlerContext ctx, HttpObject object) {
                            if (object.decoderResult().isFailure()) { state.fail(ctx, new IOException("Malformed upstream response")); return; }
                            if (object instanceof HttpResponse response) state.interim = response.status().code() < 200 && response.status().code() != 101;
                            if (state.interim) return;
                            // An event stream may be quiet for as long as nothing happens on the server.
                            if (object instanceof HttpResponse response && ctx.pipeline().get(AnswerTimeout.class) != null
                                    && response.headers().get(HttpHeaderNames.CONTENT_TYPE, "").regionMatches(true, 0, "text/event-stream", 0, 17)) {
                                ctx.pipeline().remove(AnswerTimeout.class);
                            }
                            HttpObject retained = ReferenceCountUtil.retain(object);
                            state.writes = state.writes.handle((ignored, failure) -> {
                                if (failure != null) { ReferenceCountUtil.release(retained); throw new CompletionException(failure); }
                                return (Void) null;
                            }).thenCompose(ignored -> {
                                try { return sink.write(retained).toCompletableFuture(); }
                                catch (Throwable ex) { ReferenceCountUtil.release(retained); return CompletableFuture.failedFuture(ex); }
                            });
                            if (object instanceof LastHttpContent) {
                                state.terminal = true;
                                state.writes.thenRunAsync(() -> {
                                    try { result.complete(capture.finishOrAbandon()); } catch (IOException ex) { result.completeExceptionally(ex); }
                                }, workers).exceptionally(error -> { result.completeExceptionally(error); return null; });
                            }
                        }
                        @Override public void channelInactive(ChannelHandlerContext ctx) {
                            if (!state.terminal && !result.isDone()) state.fail(ctx, new IOException("Stream ended before the response completed"));
                        }
                        @Override public void exceptionCaught(ChannelHandlerContext ctx, Throwable error) { state.fail(ctx, error); }
                    });
                }
            });
        var connected = network.connect(bootstrap, host, port, proxy != null);
        connected.addListener(f -> {
            if (!f.isSuccess()) { request.release(); result.completeExceptionally(f.cause()); }
            else {
                // Dedicated stream; no hidden automatic replay and no cross-request pooling. The request goes as the
                // aggregate path sends it (no injected "Connection: close", which servers echo and which would then
                // close the browser's keep-alive connection too); this connection is closed when the stream ends.
                connected.channel().writeAndFlush(request).addListener(sent -> {
                    if (sent.isSuccess() || state.terminal) return;
                    // The target closed without reading the upload. Its answer (413, 401) can still be waiting to be
                    // read; without one, the end of the connection is reported as for any other response.
                    if (connected.channel().isActive() && ((SocketChannel) connected.channel()).isOutputShutdown()) return;
                    // Over TLS the target's close_notify fails the upload while the answer read with it is still being stored.
                    if (state.parts > 0) { state.uploadFailure = sent.cause(); return; }
                    result.completeExceptionally(sent.cause());
                });
                // Read while the request is still going out: a server may answer (413, 401) without reading the body,
                // and then the write never completes.
                connected.channel().read();
            }
        });
        result.whenComplete((value, error) -> {
            connected.channel().close();
            Thread.ofVirtual().name("body-capture-close").start(() -> {
                try { state.work.handle((v, ex) -> null).join(); capture.close(); }
                catch (IOException ignored) { } finally { workers.shutdown(); }
            });
        });
        return result;
    }

    /** A failed write only ends the sending direction, so that what the target sent before it closed is still read. */
    private static final class TargetSocket extends NioSocketChannel {
        TargetSocket() { config().setAutoClose(false); }

        @Override protected void doWrite(ChannelOutboundBuffer out) throws Exception {
            try {
                super.doWrite(out);
            } catch (IOException failed) {
                // Netty leaves the write interest set; the event loop would spin on it while a slow client takes the answer.
                clearOpWrite();
                throw failed;
            }
        }
    }
}
