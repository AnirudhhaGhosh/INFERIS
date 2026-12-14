import importlib
import inspect
import pkgutil
from typing import Dict, List, Optional

import inferis.plugins as plugins_package
from inferis.core.plugin_base import BasePlugin


class PluginRegistry:
    """Automatically discovers and manages all format plugins."""

    def __init__(self) -> None:
        self._plugins: List[BasePlugin] = []
        self._format_map: Dict[str, BasePlugin] = {}
        self.discover_plugins()

    def discover_plugins(self) -> None:
        """Scan inferis/plugins/ and register every BasePlugin subclass found."""
        self._plugins.clear()
        self._format_map.clear()

        for _, module_name, is_pkg in pkgutil.iter_modules(plugins_package.__path__):
            if is_pkg or module_name.startswith("_"):
                continue

            full_module_name = f"inferis.plugins.{module_name}"
            module = importlib.import_module(full_module_name)

            for _, obj in inspect.getmembers(module, inspect.isclass):
                if issubclass(obj, BasePlugin) and obj is not BasePlugin:
                    plugin_instance = obj()
                    self._plugins.append(plugin_instance)

                    for fmt in plugin_instance.supported_formats:
                        self._format_map[fmt.upper()] = plugin_instance

    def get_plugin(self, file_format: str) -> Optional[BasePlugin]:
        """Return the plugin that handles a given format (e.g., 'PNG'), or None."""
        return self._format_map.get(file_format.upper())

    def list_plugins(self) -> List[str]:
        """Return the names of all loaded plugins."""
        return [plugin.name for plugin in self._plugins]

    def supported_formats(self) -> List[str]:
        """Return a sorted list of all supported file formats."""
        return sorted(self._format_map.keys())