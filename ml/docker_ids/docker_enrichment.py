"""Best-effort, read-only attribution in the correlator process only."""
import json
import subprocess
import time


class DockerEnrichment:
    def __init__(self, network="vulnlab_labnet", ttl=30, disabled=False):
        self.network = network
        self.ttl = ttl
        self.disabled = disabled
        self.cache = {}
        self.expires = 0
        self.misses = set()
        self.offline = False

    @staticmethod
    def inspect(*args):
        return json.loads(subprocess.run(
            ["docker", *args], check=True, capture_output=True, text=True, timeout=2
        ).stdout)

    def resolve(self, ip):
        if self.disabled:
            return {"attribution_status": "offline", "network": self.network}
        now = time.monotonic()
        expired = now >= self.expires
        if expired or (not self.offline and ip not in self.cache and ip not in self.misses):
            if expired:
                self.misses.clear()
            self.cache = {}
            self.offline = False
            self.expires = now + self.ttl
            try:
                network = self.inspect("network", "inspect", "--", self.network)[0]
                for cid, entry in (network.get("Containers") or {}).items():
                    for field in ("IPv4Address", "IPv6Address"):
                        addr = (entry.get(field) or "").split("/")[0]
                        if addr:
                            self.cache[addr] = (cid, entry["Name"])
            except (OSError, subprocess.SubprocessError, ValueError, IndexError,
                    KeyError, TypeError, AttributeError):
                self.cache.clear()
                self.offline = True
        result = self.cache.get(ip)
        if isinstance(result, dict):
            return result.copy()
        if result:
            cid, name = result
            try:
                config = self.inspect("inspect", "--type", "container", "--", cid)[0]["Config"]
                info = dict(attribution_status="resolved", container_id=cid[:12],
                            container_name=name, image=config["Image"], network=self.network,
                            compose_service=(config.get("Labels") or {}).get("com.docker.compose.service"))
                self.cache[ip] = info
                return info.copy()
            except (OSError, subprocess.SubprocessError, ValueError, IndexError,
                    KeyError, TypeError, AttributeError):
                # An ephemeral container may disappear between the two reads.
                self.cache.pop(ip, None)
        self.misses.add(ip)
        return {"attribution_status": "offline" if self.offline else "unresolved",
                "network": self.network}
