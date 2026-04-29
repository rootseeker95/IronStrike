"""DNS resolver builder for IronStrike modules."""

import dns.resolver


def build_resolver(config: dict) -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver()
    resolver.timeout = config.get("timeout", 5)
    resolver.lifetime = config.get("timeout", 5) * 2
    return resolver
