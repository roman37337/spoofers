#include <windows.h>
#include <winternl.h>
#include <setupapi.h>
#include <wbemidl.h>
#include <comdef.h>
#include <iostream>
#include <string>
#include <random>
#include <sstream>
#include <iomanip>

#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "advapi32.lib")

static std::mt19937_64 g_rng{ std::random_device{}() };

std::string RandomHex(size_t len) {
    std::ostringstream ss;
    for (size_t i = 0; i < len; i++) {
        ss << std::hex << (g_rng() & 0xF);
    }
    return ss.str();
}

std::string RandomGuid() {
    std::ostringstream ss;
    ss << std::hex << std::setfill('0')
       << std::setw(8) << (uint32_t)g_rng() << '-'
       << std::setw(4) << (uint16_t)g_rng() << '-'
       << std::setw(4) << (uint16_t)g_rng() << '-'
       << std::setw(4) << (uint16_t)g_rng() << '-'
       << std::setw(12) << (uint64_t)(g_rng() & 0xFFFFFFFFFFFFULL);
    return ss.str();
}

std::string RandomMac() {
    static const uint8_t ouis[][3] = {
        {0x00, 0x1A, 0x2B}, {0x00, 0x50, 0x56}, {0x00, 0x0C, 0x29},
        {0x00, 0x1B, 0x21}, {0x00, 0x24, 0x7E}, {0x00, 0x26, 0x18}
    };
    const auto& oui = ouis[g_rng() % (sizeof(ouis) / sizeof(ouis[0]))];
    std::ostringstream ss;
    ss << std::hex << std::setfill('0');
    ss << std::setw(2) << (int)oui[0] << ':'
       << std::setw(2) << (int)oui[1] << ':'
       << std::setw(2) << (int)oui[2];
    for (int i = 0; i < 3; i++) {
        ss << ':' << std::setw(2) << (int)(g_rng() & 0xFF);
    }
    return ss.str();
}

std::wstring ToWide(const std::string& s) {
    return std::wstring(s.begin(), s.end());
}

bool SpoofRegistry() {
    HKEY hKey;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Cryptography", 0,
        KEY_WRITE, &hKey) != ERROR_SUCCESS) return false;

    std::wstring guid = ToWide(RandomGuid());
    RegSetValueExW(hKey, L"MachineGuid", 0, REG_SZ,
        (const BYTE*)guid.c_str(), (DWORD)((guid.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(hKey);

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0,
        KEY_WRITE, &hKey) == ERROR_SUCCESS) {
        std::wstring pid = ToWide(RandomHex(20));
        RegSetValueExW(hKey, L"ProductId", 0, REG_SZ,
            (const BYTE*)pid.c_str(), (DWORD)((pid.size() + 1) * sizeof(wchar_t)));
        RegCloseKey(hKey);
    }
    return true;
}

typedef BOOL(WINAPI* DeviceIoControl_t)(HANDLE, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
static DeviceIoControl_t g_origDeviceIoControl = nullptr;

BOOL WINAPI HookedDeviceIoControl(HANDLE hDevice, DWORD dwIoControlCode,
    LPVOID lpInBuffer, DWORD nInBufferSize, LPVOID lpOutBuffer,
    DWORD nOutBufferSize, LPDWORD lpBytesReturned, LPOVERLAPPED lpOverlapped) {

    BOOL ret = g_origDeviceIoControl(hDevice, dwIoControlCode, lpInBuffer,
        nInBufferSize, lpOutBuffer, nOutBufferSize, lpBytesReturned, lpOverlapped);
    if (!ret) return ret;

    if (dwIoControlCode == IOCTL_STORAGE_QUERY_PROPERTY &&
        lpOutBuffer && nOutBufferSize >= sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
        auto* desc = (STORAGE_DEVICE_DESCRIPTOR*)lpOutBuffer;
        if (desc->SerialNumberOffset && desc->SerialNumberOffset < nOutBufferSize) {
            char* serial = (char*)lpOutBuffer + desc->SerialNumberOffset;
            std::string fake = RandomHex(16);
            size_t room = nOutBufferSize - desc->SerialNumberOffset - 1;
            size_t n = min(fake.size(), room);
            memcpy(serial, fake.c_str(), n);
            serial[n] = '\0';
        }
    }
    return ret;
}

bool SpoofMac() {
    HKEY hNet;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}",
        0, KEY_READ, &hNet) != ERROR_SUCCESS) return false;

    DWORD idx = 0;
    wchar_t subKey[256];
    bool any = false;
    while (RegEnumKeyW(hNet, idx++, subKey, 256) == ERROR_SUCCESS) {
        HKEY hSub;
        std::wstring path = L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}\\";
        path += subKey;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0,
            KEY_READ | KEY_WRITE, &hSub) == ERROR_SUCCESS) {
            wchar_t drvDesc[256];
            DWORD size = sizeof(drvDesc);
            if (RegQueryValueExW(hSub, L"DriverDesc", nullptr, nullptr,
                (LPBYTE)drvDesc, &size) == ERROR_SUCCESS) {
                std::wstring mac = ToWide(RandomMac());
                RegSetValueExW(hSub, L"NetworkAddress", 0, REG_SZ,
                    (const BYTE*)mac.c_str(), (DWORD)((mac.size() + 1) * sizeof(wchar_t)));
                any = true;
            }
            RegCloseKey(hSub);
        }
    }
    RegCloseKey(hNet);
    return any;
}

bool InstallHook() {
    HMODULE hKernel = GetModuleHandleW(L"kernel32.dll");
    if (!hKernel) return false;
    BYTE* target = (BYTE*)GetProcAddress(hKernel, "DeviceIoControl");
    if (!target) return false;

    g_origDeviceIoControl = (DeviceIoControl_t)target;

    DWORD oldProtect;
    if (!VirtualProtect(target, 12, PAGE_EXECUTE_READWRITE, &oldProtect)) return false;

    target[0] = 0x48; target[1] = 0xB8;
    *(uint64_t*)&target[2] = (uint64_t)HookedDeviceIoControl;
    target[10] = 0xFF; target[11] = 0xE0;

    VirtualProtect(target, 12, oldProtect, &oldProtect);
    return true;
}

int main() {
    std::cout << "[*] Spoofing registry...\n";
    std::cout << (SpoofRegistry() ? "    ok\n" : "    FAIL\n");
    std::cout << "[*] Spoofing MAC...\n";
    std::cout << (SpoofMac() ? "    ok\n" : "    FAIL\n");
    std::cout << "[*] Installing DeviceIoControl hook...\n";
    std::cout << (InstallHook() ? "    ok\n" : "    FAIL\n");
    std::cout << "[+] User-mode layer done. Reboot for registry/MAC; kernel layer for SMBIOS/disk.\n";
    return 0;
}