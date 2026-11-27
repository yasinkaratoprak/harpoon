package com.harpoon.core;

import io.netty.channel.EventLoopGroup;

/** Test access to the package-private response body limit of {@link Http2ExpertSender}. */
public final class Http2ExpertAccess {
    private Http2ExpertAccess() { }
    public static Http2ExpertSender withMaxBody(EventLoopGroup group, int maxBody) {
        return new Http2ExpertSender(group, null, null, maxBody);
    }
}
