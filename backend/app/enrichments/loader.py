# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Discovers and runs registered host enrichment plugins against a host after scan processing.

import importlib
import pkgutil
from sqlalchemy.orm import Session
from app.enrichments.base import BaseEnricher
from app.enrichments import plugins


def discover_enrichers() -> list[BaseEnricher]:
    enrichers: list[BaseEnricher] = []
    for _, module_name, _ in pkgutil.iter_modules(plugins.__path__):
        mod = importlib.import_module(f"app.enrichments.plugins.{module_name}")
        for attr in dir(mod):
            obj = getattr(mod, attr)
            if isinstance(obj, type) and issubclass(obj, BaseEnricher) and obj is not BaseEnricher:
                instance = obj()
                if instance.enabled:
                    enrichers.append(instance)
    return enrichers


def run_enrichments_for_host(db: Session, host_id: int) -> list[dict]:
    results: list[dict] = []
    for enricher in discover_enrichers():
        results.append(enricher.enrich_host(db, host_id))
    return results
