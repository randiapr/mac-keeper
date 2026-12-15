"""macOS system, process, and network collectors."""

from __future__ import annotations

from mac_keeper.collectors.network import NetworkCollector
from mac_keeper.collectors.process import ProcessCollector
from mac_keeper.collectors.system import SystemCollector

__all__ = ["NetworkCollector", "ProcessCollector", "SystemCollector"]
