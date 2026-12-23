package com.harpoon.core;

import io.netty.buffer.ByteBuf;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelOutboundHandlerAdapter;
import io.netty.channel.ChannelPromise;

import java.nio.charset.StandardCharsets;

/**
 * Keeps non-ASCII bytes in the request target as they were. {@link RawHttp} carries every byte of the head as one
 * ISO-8859-1 character, but Netty's request encoder writes the target as UTF-8, so a raw {@code C5 9F} would leave as
 * {@code C3 85 C2 9F}. Placed directly before the {@code HttpClientCodec}, it undoes that in the first request written
 * and then removes itself (each of these connections sends one request).
 */
final class RawRequestTarget extends ChannelOutboundHandlerAdapter {

    @Override
    public void write(ChannelHandlerContext ctx, Object msg, ChannelPromise promise) throws Exception {
        Object out = msg instanceof ByteBuf head ? restore(ctx, head) : msg;
        ctx.pipeline().remove(this);
        ctx.write(out, promise);
    }

    /** {@code head} starts with the encoded request line; returned as it is when the target is plain ASCII. */
    private static ByteBuf restore(ChannelHandlerContext ctx, ByteBuf head) {
        int start = head.readerIndex();
        int lineEnd = head.indexOf(start, head.writerIndex(), (byte) '\n');
        int from = lineEnd < 0 ? -1 : head.indexOf(start, lineEnd, (byte) ' ');
        int to = from < 0 ? -1 : head.indexOf(lineEnd, from, (byte) ' '); // from the end: the last space of the line
        if (to <= from || head.forEachByte(from, to - from, b -> b >= 0) < 0) {
            return head;
        }
        byte[] target = head.toString(from + 1, to - from - 1, StandardCharsets.UTF_8).getBytes(StandardCharsets.ISO_8859_1);
        ByteBuf fixed = ctx.alloc().buffer(head.readableBytes());
        fixed.writeBytes(head, start, from + 1 - start).writeBytes(target).writeBytes(head, to, head.writerIndex() - to);
        head.release();
        return fixed;
    }
}
