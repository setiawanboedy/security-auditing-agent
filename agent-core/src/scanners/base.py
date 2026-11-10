from abc import ABC, abstractmethod
from typing import List, Union, Dict, Any
from ..schemas.state import VulnerabilityItem


class BaseScanner(ABC):
    """Abstract base class for deterministic vulnerability scanners."""

    @abstractmethod
    def parse_report(self, raw_report: Union[str, Dict[str, Any]]) -> List[VulnerabilityItem]:
        """Parse raw scanner output (JSON string or dict) into standardized VulnerabilityItem list."""
        pass

    @abstractmethod
    async def scan(self, target_dir: str) -> List[VulnerabilityItem]:
        """Execute scanner CLI against the target directory and return parsed findings."""
        pass

