# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Abstract base class defining the interface for host enrichment plugins.

from abc import ABC, abstractmethod
from sqlalchemy.orm import Session


class BaseEnricher(ABC):
    name: str = "base_enricher"
    enabled: bool = True

    @abstractmethod
    def enrich_host(self, db: Session, host_id: int) -> dict:
        """Applica arricchimento, correlazioni o controlli su un nodo e restituisce un esito."""
        raise NotImplementedError
