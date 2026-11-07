"""The built-in module catalogue.

Importing this module is deliberately side-effect free. The registry imports it
lazily so ``reconforge.modules`` never has to import the engine or CLI.
"""

from __future__ import annotations

from typing import Any

from reconforge.modules.base import BaseModule
from reconforge.modules.passive.certificates import CertificateTransparencyModule
from reconforge.modules.passive.dns_records import DnsRecordsModule
from reconforge.modules.passive.dnssec import DnssecModule
from reconforge.modules.passive.mail import MailPostureModule
from reconforge.modules.passive.rdap import RdapModule
from reconforge.modules.passive.wayback import WaybackModule

BUILTIN_MODULES: tuple[type[BaseModule[Any]], ...] = (
    DnsRecordsModule,
    DnssecModule,
    MailPostureModule,
    CertificateTransparencyModule,
    WaybackModule,
    RdapModule,
)

__all__ = ["BUILTIN_MODULES"]
