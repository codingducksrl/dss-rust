/*
 * dss-native
 * SPDX-FileCopyrightText: 2026 Coding Duck
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
package it.codingduck.dssnative.engine;

import java.net.DatagramSocket;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketException;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.function.Predicate;

import org.apache.hc.client5.http.SystemDefaultDnsResolver;

/**
 * A host's addresses as the system resolves them, without the IPv6 ones this machine has no route to (CI runners,
 * AWS Lambda without IPv6): a connection to them can only fail. HttpClient tries a host's addresses in turn and
 * reports the last failure, so an unroutable IPv6 address tried after a TLS refusal would report "Network is
 * unreachable" in place of the refusal (PKIX). When no address is left, all are kept: the connection fails as before.
 */
final class ReachableDnsResolver extends SystemDefaultDnsResolver {

    static final ReachableDnsResolver INSTANCE = new ReachableDnsResolver();

    @Override
    public InetAddress[] resolve(String host) throws UnknownHostException {
        return reachable(super.resolve(host), ReachableDnsResolver::routed);
    }

    static InetAddress[] reachable(InetAddress[] all, Predicate<InetAddress> routed) {
        InetAddress[] kept = Arrays.stream(all).filter(a -> !(a instanceof Inet6Address) || routed.test(a))
                .toArray(InetAddress[]::new);
        return kept.length > 0 ? kept : all;
    }

    /** Whether the kernel has a route to the address: connecting a UDP socket looks it up, and sends nothing. */
    static boolean routed(InetAddress address) {
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.connect(new InetSocketAddress(address, 443));
            return true;
        } catch (SocketException e) {
            return false;
        }
    }
}
