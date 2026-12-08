# FirefoxSpoofDefault

A Windhawk mod that makes Firefox's own Windows default-browser checks report
that Firefox is the default browser, without changing Windows' actual default
associations.

## Install

1. Open Windhawk and create a mod.
2. Paste the contents of [firefox-default-browser-spoof.wh.cpp](./firefox-default-browser-spoof.wh.cpp)
   into the mod editor and compile it.
3. Enable the mod and restart Firefox.

## Scope and behavior

When Firefox creates Windows' `IApplicationAssociationRegistration` interface,
the mod locates and hooks its `QueryCurrentDefault` method. It substitutes
Firefox's registered ProgID only for the `http` and `.html` checks used by
Firefox's Windows shell service. It supports regular desktop and packaged
Firefox registrations. Firefox's background `defaultagent` task is excluded so
its reporting continues to reflect the real Windows default.

The mod does not edit Firefox binaries or change registry values. Windhawk
loads the compiled mod into the running process and applies a function hook in
memory. Windows defaults and link handling remain unchanged.

Firefox and Windows updates can change these implementation details. The mod
has not been runtime-tested on Windows from this development environment;
the listed associations and hook boundary are based on the linked upstream
source. Version 1.1 fixes the COM vtable slot: `QueryCurrentDefault` is the
first interface method after `IUnknown` (slot 3).
