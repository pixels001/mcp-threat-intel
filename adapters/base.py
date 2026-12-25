from models import IOCResult

class BaseAdapter:
    name: str = "base"
    supported_types: set[str] = set()

    async def lookup_ip(self, ip: str) -> IOCResult:
        raise NotImplementedError

    async def lookup_domain(self, domain: str) -> IOCResult:
        raise NotImplementedError

    async def lookup_hash(self, file_hash: str) -> IOCResult:
        raise NotImplementedError
