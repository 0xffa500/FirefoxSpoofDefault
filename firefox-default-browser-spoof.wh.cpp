// ==WindhawkMod==
// @id              firefox-default-browser-spoof
// @name            Firefox Default Browser Spoof
// @description     Make Firefox's default-browser checks report true
// @version         1.1
// @author          Local mod
// @include         firefox.exe
// @architecture    x86
// @architecture    x86-64
// @compilerOptions -ladvapi32 -lole32 -lshell32 -luuid
// @license         MIT
// ==/WindhawkMod==

// ==WindhawkModReadme==
/*
# Firefox Default Browser Spoof

**Warning:** This project and its code are entirely AI-generated and have not
been independently audited. This mod hooks functions inside Firefox and may
cause instability or unexpected behavior. Use it at your own risk; you are
solely responsible for deciding whether to use it and for any consequences.

Hooks the Windows association query inside `firefox.exe` so Firefox's own
default-browser check sees Firefox's registered ProgID for `http` and `.html`.
It does not change Windows defaults, write registry values, or modify Firefox
files. Windhawk applies the function hook to the running process.

Download Windhawk from [windhawk.net](https://windhawk.net/) or its
[GitHub releases](https://github.com/ramensoftware/windhawk/releases/latest).
See the [Windhawk wiki](https://github.com/ramensoftware/windhawk/wiki) and
[mod creation guide](https://github.com/ramensoftware/windhawk/wiki/Creating-a-new-mod)
for documentation.

The Firefox background `defaultagent` task is deliberately excluded so its
default-browser reporting continues to see the real Windows association.

This follows Firefox's current Windows shell-service implementation. Firefox
or Windows updates may change that implementation or the COM details it uses.

Sources:
- [Firefox Windows shell service](https://github.com/mozilla-firefox/firefox/blob/main/browser/components/shell/nsWindowsShellService.cpp)
- [Firefox default-browser implementation notes](https://github.com/mozilla-firefox/firefox/blob/main/browser/components/shell/docs/set-default.md)
- [Windhawk mod creation guide](https://github.com/ramensoftware/windhawk/wiki/Creating-a-new-mod)
*/
// ==/WindhawkModReadme==

#include <windows.h>
#include <appmodel.h>
#include <shobjidl.h>
#include <shellapi.h>
#include <wchar.h>

namespace {

// QueryCurrentDefault follows the three IUnknown entries in this interface.
constexpr size_t kQueryCurrentDefaultVtableIndex = 3;
constexpr size_t kProgIdBufferChars = 256;

using QueryCurrentDefault_t = HRESULT(STDMETHODCALLTYPE*)(
    IApplicationAssociationRegistration* registration,
    LPCWSTR association,
    ASSOCIATIONTYPE associationType,
    ASSOCIATIONLEVEL associationLevel,
    LPWSTR* progId);

using CoCreateInstance_t = decltype(&CoCreateInstance);

QueryCurrentDefault_t g_queryCurrentDefaultOriginal = nullptr;
void* g_queryCurrentDefaultTarget = nullptr;
HMODULE g_associationModule = nullptr;
CoCreateInstance_t g_coCreateInstanceOriginal = nullptr;
void* g_coCreateInstanceTarget = nullptr;
HMODULE g_coCreateInstanceModule = nullptr;
SRWLOCK g_hookSetupLock = SRWLOCK_INIT;
bool g_queryHookSetupAttempted = false;
bool g_queryHookInstalled = false;
bool g_coCreateInstanceHookInstalled = false;

bool ShouldSkipProcess() {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) {
        Wh_Log(L"Couldn't parse the process command line; skipping");
        return true;
    }

    bool isDefaultAgent = false;
    for (int i = 1; i + 1 < argc; ++i) {
        if (_wcsicmp(argv[i], L"--backgroundtask") == 0 &&
            _wcsicmp(argv[i + 1], L"defaultagent") == 0) {
            isDefaultAgent = true;
            break;
        }
    }

    LocalFree(argv);
    if (isDefaultAgent) {
        Wh_Log(L"Skipping Firefox default-agent background task");
    }
    return isDefaultAgent;
}

bool IsTargetAssociation(LPCWSTR association,
                         ASSOCIATIONTYPE associationType,
                         ASSOCIATIONLEVEL associationLevel) {
    if (!association || associationLevel != AL_EFFECTIVE) {
        return false;
    }

    if (associationType == AT_URLPROTOCOL &&
        _wcsicmp(association, L"http") == 0) {
        return true;
    }

    return associationType == AT_FILEEXTENSION &&
           _wcsicmp(association, L".html") == 0;
}

bool GetPackagedProgId(LPCWSTR association,
                       PWSTR progId,
                       size_t progIdBufferChars) {
    wchar_t packageName[512] = {};
    UINT32 packageNameLength = ARRAYSIZE(packageName);
    LONG status =
        GetCurrentPackageFullName(&packageNameLength, packageName);
    if (status != ERROR_SUCCESS) {
        return false;
    }

    const bool isProtocol = association[0] != L'.';
    const wchar_t* pathPrefix =
        L"Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\"
        L"AppModel\\Repository\\Packages\\";
    const wchar_t* pathSuffix =
        isProtocol ? L"\\App\\Capabilities\\URLAssociations"
                   : L"\\App\\Capabilities\\FileAssociations";
    const size_t pathPrefixLength = wcslen(pathPrefix);
    const size_t packageNameActualLength = wcslen(packageName);
    const size_t pathSuffixLength = wcslen(pathSuffix);

    wchar_t associationPath[512] = {};
    const size_t associationPathLength =
        pathPrefixLength + packageNameActualLength + pathSuffixLength;
    if (associationPathLength + 1 > ARRAYSIZE(associationPath)) {
        return false;
    }

    CopyMemory(associationPath, pathPrefix,
               pathPrefixLength * sizeof(wchar_t));
    CopyMemory(associationPath + pathPrefixLength, packageName,
               packageNameActualLength * sizeof(wchar_t));
    CopyMemory(associationPath + pathPrefixLength + packageNameActualLength,
               pathSuffix, (pathSuffixLength + 1) * sizeof(wchar_t));

    wchar_t registeredProgId[kProgIdBufferChars] = {};
    DWORD dataSize = sizeof(registeredProgId);
    status = RegGetValueW(HKEY_CLASSES_ROOT, associationPath, association,
                          RRF_RT_REG_SZ, nullptr, registeredProgId, &dataSize);
    if (status != ERROR_SUCCESS || dataSize < sizeof(wchar_t) ||
        dataSize > sizeof(registeredProgId) ||
        dataSize % sizeof(wchar_t) != 0) {
        return false;
    }

    registeredProgId[ARRAYSIZE(registeredProgId) - 1] = L'\0';
    const size_t registeredProgIdLength = wcslen(registeredProgId);
    if (registeredProgIdLength + 1 > progIdBufferChars) {
        return false;
    }

    CopyMemory(progId, registeredProgId,
               (registeredProgIdLength + 1) * sizeof(wchar_t));
    return true;
}

bool GetUnpackagedProgId(LPCWSTR association,
                         PWSTR progId,
                         size_t progIdBufferChars) {
    PWSTR appUserModelId = nullptr;
    HRESULT hr = GetCurrentProcessExplicitAppUserModelID(&appUserModelId);
    if (FAILED(hr) || !appUserModelId) {
        if (appUserModelId) {
            CoTaskMemFree(appUserModelId);
        }
        return false;
    }

    const bool isProtocol = association[0] != L'.';
    const wchar_t* prefix = isProtocol ? L"FirefoxURL-" : L"FirefoxHTML-";
    const size_t prefixLength = wcslen(prefix);
    const size_t appUserModelIdLength = wcslen(appUserModelId);
    if (prefixLength + appUserModelIdLength + 1 > progIdBufferChars) {
        CoTaskMemFree(appUserModelId);
        return false;
    }

    CopyMemory(progId, prefix, prefixLength * sizeof(wchar_t));
    CopyMemory(progId + prefixLength, appUserModelId,
               (appUserModelIdLength + 1) * sizeof(wchar_t));
    CoTaskMemFree(appUserModelId);

    HKEY key = nullptr;
    LONG status = RegOpenKeyExW(HKEY_CLASSES_ROOT, progId, 0, KEY_READ,
                                &key);
    if (status != ERROR_SUCCESS) {
        progId[0] = L'\0';
        return false;
    }

    RegCloseKey(key);
    return true;
}

bool GetFirefoxProgId(LPCWSTR association,
                      PWSTR progId,
                      size_t progIdBufferChars) {
    UINT32 packageNameLength = 0;
    LONG status = GetCurrentPackageFullName(&packageNameLength, nullptr);
    if (status == APPMODEL_ERROR_NO_PACKAGE) {
        return GetUnpackagedProgId(association, progId, progIdBufferChars);
    }

    if (status != ERROR_INSUFFICIENT_BUFFER) {
        return false;
    }

    return GetPackagedProgId(association, progId, progIdBufferChars);
}

HRESULT STDMETHODCALLTYPE QueryCurrentDefault_Hook(
    IApplicationAssociationRegistration* registration,
    LPCWSTR association,
    ASSOCIATIONTYPE associationType,
    ASSOCIATIONLEVEL associationLevel,
    LPWSTR* progId) {
    HRESULT hr = g_queryCurrentDefaultOriginal(
        registration, association, associationType, associationLevel, progId);

    if (!progId ||
        !IsTargetAssociation(association, associationType, associationLevel)) {
        return hr;
    }

    Wh_Log(L"QueryCurrentDefault matched Firefox default-browser check");

    wchar_t firefoxProgId[kProgIdBufferChars] = {};
    if (!GetFirefoxProgId(association, firefoxProgId,
                          ARRAYSIZE(firefoxProgId))) {
        Wh_Log(L"Couldn't resolve Firefox's registered ProgID; preserving "
               L"the original query result");
        return hr;
    }

    const size_t allocationSize =
        (wcslen(firefoxProgId) + 1) * sizeof(wchar_t);
    auto replacement = static_cast<PWSTR>(CoTaskMemAlloc(allocationSize));
    if (!replacement) {
        return hr;
    }

    CopyMemory(replacement, firefoxProgId, allocationSize);
    if (SUCCEEDED(hr) && *progId) {
        CoTaskMemFree(*progId);
    }

    *progId = replacement;
    Wh_Log(L"Returning Firefox's ProgID (original HRESULT 0x%08X)", hr);
    return S_OK;
}

HRESULT WINAPI CoCreateInstance_Hook(REFCLSID classId,
                                     LPUNKNOWN outer,
                                     DWORD classContext,
                                     REFIID interfaceId,
                                     LPVOID* result) {
    HRESULT hr = g_coCreateInstanceOriginal(classId, outer, classContext,
                                            interfaceId, result);
    if (FAILED(hr) || !result || !*result ||
        !IsEqualCLSID(classId, CLSID_ApplicationAssociationRegistration) ||
        !IsEqualIID(interfaceId, IID_IApplicationAssociationRegistration)) {
        return hr;
    }

    AcquireSRWLockExclusive(&g_hookSetupLock);
    if (!g_queryHookSetupAttempted) {
        g_queryHookSetupAttempted = true;

        auto registration =
            static_cast<IApplicationAssociationRegistration*>(*result);
        void** vtable = *reinterpret_cast<void***>(registration);
        g_queryCurrentDefaultTarget =
            vtable[kQueryCurrentDefaultVtableIndex];

        if (!g_queryCurrentDefaultTarget) {
            Wh_Log(L"QueryCurrentDefault wasn't found in the interface vtable");
        } else if (!GetModuleHandleExW(
                       GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                       reinterpret_cast<LPCWSTR>(g_queryCurrentDefaultTarget),
                       &g_associationModule)) {
            Wh_Log(L"Couldn't pin the association module: %u", GetLastError());
        } else if (!Wh_SetFunctionHook(
                       g_queryCurrentDefaultTarget,
                       reinterpret_cast<void*>(QueryCurrentDefault_Hook),
                       reinterpret_cast<void**>(
                           &g_queryCurrentDefaultOriginal))) {
            Wh_Log(L"Wh_SetFunctionHook failed for QueryCurrentDefault");
        } else {
            g_queryHookInstalled = true;
            if (!Wh_ApplyHookOperations()) {
                Wh_Log(L"Couldn't apply the QueryCurrentDefault hook");
            } else {
                Wh_Log(L"QueryCurrentDefault hook installed at %p",
                       g_queryCurrentDefaultTarget);
            }
        }
    }
    ReleaseSRWLockExclusive(&g_hookSetupLock);

    return hr;
}

}  // namespace

BOOL Wh_ModInit() {
    if (ShouldSkipProcess()) {
        return TRUE;
    }

    g_coCreateInstanceTarget = reinterpret_cast<void*>(CoCreateInstance);
    if (!GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
            reinterpret_cast<LPCWSTR>(g_coCreateInstanceTarget),
            &g_coCreateInstanceModule)) {
        Wh_Log(L"Couldn't pin the COM module: %u", GetLastError());
        return FALSE;
    }

    if (!Wh_SetFunctionHook(
            g_coCreateInstanceTarget,
            reinterpret_cast<void*>(CoCreateInstance_Hook),
            reinterpret_cast<void**>(&g_coCreateInstanceOriginal))) {
        Wh_Log(L"Wh_SetFunctionHook failed for CoCreateInstance");
        FreeLibrary(g_coCreateInstanceModule);
        g_coCreateInstanceModule = nullptr;
        return FALSE;
    }

    g_coCreateInstanceHookInstalled = true;
    Wh_Log(L"Association-query interception initialized");
    return TRUE;
}

void Wh_ModBeforeUninit() {
    if (!g_queryHookInstalled && !g_coCreateInstanceHookInstalled) {
        return;
    }

    AcquireSRWLockExclusive(&g_hookSetupLock);

    BOOL removalsQueued = TRUE;
    if (g_queryHookInstalled &&
        !Wh_RemoveFunctionHook(g_queryCurrentDefaultTarget)) {
        removalsQueued = FALSE;
    }
    if (g_coCreateInstanceHookInstalled &&
        !Wh_RemoveFunctionHook(g_coCreateInstanceTarget)) {
        removalsQueued = FALSE;
    }

    if (removalsQueued && Wh_ApplyHookOperations()) {
        g_queryHookInstalled = false;
        g_coCreateInstanceHookInstalled = false;
    } else {
        Wh_Log(L"Hook removal failed; keeping hook modules loaded");
    }

    ReleaseSRWLockExclusive(&g_hookSetupLock);
}

void Wh_ModUninit() {
    if (g_queryHookInstalled || g_coCreateInstanceHookInstalled) {
        return;
    }

    if (g_associationModule) {
        FreeLibrary(g_associationModule);
        g_associationModule = nullptr;
    }
    if (g_coCreateInstanceModule) {
        FreeLibrary(g_coCreateInstanceModule);
        g_coCreateInstanceModule = nullptr;
    }
}
