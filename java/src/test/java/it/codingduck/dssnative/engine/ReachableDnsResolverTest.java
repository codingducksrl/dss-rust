/*
 * dss-native
 * SPDX-FileCopyrightText: 2026 Coding Duck
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
package it.codingduck.dssnative.engine;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;

import org.junit.jupiter.api.Test;

class ReachableDnsResolverTest {

    @Test
    void onlyIpv6AddressesWithoutARouteAreDropped() throws Exception {
        InetAddress v4 = InetAddress.getByName("192.0.2.1");
        InetAddress v6 = InetAddress.getByName("2001:db8::1");
        InetAddress[] both = {v6, v4};
        assertArrayEquals(new InetAddress[] {v4}, ReachableDnsResolver.reachable(both, a -> false));
        assertArrayEquals(both, ReachableDnsResolver.reachable(both, a -> true));
        // A host with IPv6 addresses only keeps them: its connection fails as it would.
        assertArrayEquals(new InetAddress[] {v6}, ReachableDnsResolver.reachable(new InetAddress[] {v6}, a -> false));
        assertTrue(ReachableDnsResolver.routed(InetAddress.getByName("127.0.0.1")));
        assertArrayEquals(new InetAddress[] {InetAddress.getByName("192.0.2.7")},
                ReachableDnsResolver.INSTANCE.resolve("192.0.2.7"));
    }
}
