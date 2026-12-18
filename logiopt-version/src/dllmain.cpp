#include <string>
#include <fstream>
#include <iostream>
#include <memory>
#include <vector>
#include <algorithm>
#include <intrin.h>
#include <shlobj.h>
#include <windows.h>
#include <KnownFolders.h>
#include <TlHelp32.h>

#include "common.hpp"
#include "version_dll.hpp"

#include "hooking.hpp"
#include "utilities.hpp"

#define CONF_DIR L"logioptionsplus"
#define CONF_FILE L"wheel_apps_list.txt"
#define PROGRAM_NAME L"logioptionsplus_agent.exe"
#ifdef _WIN64
// TARGET_MACHINE_CODE is the unique byte sequence of target code in procedure to search for
#define TARGET_MACHINE_CODE_V100 0x48, 0x8D, 0x4C, 0x24, 0x78, 0x48, 0x83, 0xFF, 0x10, 0x48, 0x0F, 0x43, 0xCB, 0x48, 0x83, 0xFE, 0x0B, 0x75, 0x17, 0x4C, 0x8B, 0xC6
#define TARGET_MACHINE_CODE_V146 0x48, 0x8D, 0x4D, 0xFF, 0x49, 0x83, 0xFE, 0x10, 0x48, 0x0F, 0x43, 0xCE, 0x48, 0x83, 0xFB, 0x0B, 0x75, 0x17, 0x4C, 0x8B, 0xC3
#define TARGET_MACHINE_CODE_V168 0x48, 0x8D, 0x4D, 0xDF, 0x49, 0x83, 0xFE, 0x10, 0x48, 0x0F, 0x43, 0xCF, 0x48, 0x83, 0xFB, 0x0B, 0x75, 0x17, 0x4C, 0x8B, 0xC3
#define TARGET_MACHINE_CODE_V186 0x48, 0x8D, 0x4D, 0xC0, 0x49, 0x83, 0xFE, 0x10, 0x48, 0x0F, 0x43, 0xCF, 0x48, 0x83, 0xFB, 0x0B, 0x75, 0x17, 0x4C, 0x8B, 0xC3
#define TARGET_MACHINE_CODE_V194 0x48, 0x8D, 0x4D, 0x00, 0x48, 0x83, 0xFE, 0x0F, 0x48, 0x0F, 0x47, 0xCF, 0x48, 0x83, 0xFB, 0x0B, 0x75, 0x17, 0x4C, 0x8B, 0xC3
#define TARGET_MACHINE_CODE_V206_V300 0x48, 0x8D, 0x4D, 0x40, 0x48, 0x83, 0xFE, 0x0F, 0x48, 0x0F, 0x47, 0xCF, 0x48, 0x83, 0xFB, 0x0B, 0x75, 0x17, 0x4C, 0x8B, 0xC3
// HOOK_MACHINE_CODE is the byte sequence of code to be replaced by injected code that is close to and after the found target code
// (5 bytes minimum)
#define HOOK_MACHINE_CODE_V100 0x88, 0x45, 0x28, 0x48, 0x8B, 0x7D, 0x08
#define HOOK_MACHINE_CODE_V146 0x41, 0x88, 0x44, 0x24, 0x28, 0x4D, 0x8B, 0x64, 0x24, 0x08
#define HOOK_MACHINE_CODE_V168 0x41, 0x88, 0x44, 0x24, 0x28, 0x4D, 0x8B, 0x64, 0x24, 0x08
#define HOOK_MACHINE_CODE_V186 0x41, 0x88, 0x44, 0x24, 0x28, 0x4D, 0x8B, 0x64, 0x24, 0x08
#define HOOK_MACHINE_CODE_V194 0x41, 0x88, 0x47, 0x28, 0x49, 0x8B, 0x7F, 0x08
#define HOOK_MACHINE_CODE_V206_V310 0x41, 0x88, 0x46, 0x28, 0x49, 0x8B, 0x7E, 0x08
#define HOOK_MACHINE_CODE_V300 0x41, 0x88, 0x46, 0x30, 0x49, 0x8B, 0x7E, 0x08
#define MAX_PATCH_CODE_DISP 0x20
#else
#define TARGET_MACHINE_CODE 0x48, 0x8D, 0x4C, 0x24, 0x78, 0x48, 0x83, 0xFF, 0x10, 0x48, 0x0F, 0x43, 0xCB, 0x48, 0x83, 0xFE, 0x0B, 0x75, 0x17, 0x4C, 0x8B, 0xC6
#define HOOK_MACHINE_CODE 0x88, 0x45, 0x28, 0x48, 0x8B, 0x7D, 0x08
#define MAX_PATCH_CODE_DISP 0x20
#endif

const wchar_t logioptions_agent_process_name[] = PROGRAM_NAME;
constexpr byte logioptions_target_code_V100[] = { TARGET_MACHINE_CODE_V100 };
constexpr byte logioptions_target_code_V146[] = { TARGET_MACHINE_CODE_V146 };
constexpr byte logioptions_target_code_V168[] = { TARGET_MACHINE_CODE_V168 };
constexpr byte logioptions_target_code_V186[] = { TARGET_MACHINE_CODE_V186 };
constexpr byte logioptions_target_code_V194[] = { TARGET_MACHINE_CODE_V194 };
constexpr byte logioptions_target_code_V206_V300[] = { TARGET_MACHINE_CODE_V206_V300 };
constexpr byte logioptions_hook_code_V100[] = { HOOK_MACHINE_CODE_V100 };
constexpr byte logioptions_hook_code_V146[] = { HOOK_MACHINE_CODE_V146 };
constexpr byte logioptions_hook_code_V168[] = { HOOK_MACHINE_CODE_V168 };
constexpr byte logioptions_hook_code_V186[] = { HOOK_MACHINE_CODE_V186 };
constexpr byte logioptions_hook_code_V194[] = { HOOK_MACHINE_CODE_V194 };
constexpr byte logioptions_hook_code_V206_V310[] = { HOOK_MACHINE_CODE_V206_V310 };
constexpr byte logioptions_hook_code_V300[] = { HOOK_MACHINE_CODE_V300 };
constexpr long code_memory_protection = PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;

std::vector<std::string> enabled_names;
std::vector<std::string> disabled_names;

extern "C"
{
    extern void* original_jump_address;

    extern void injected_handler_V100();
    extern void injected_handler_V146();
    extern void injected_handler_V168();
    extern void injected_handler_V186();
    extern void injected_handler_V194();
    extern void injected_handler_V206_V310();
    extern void injected_handler_V300();

    bool patched_switch_foreground_process_handler(const char* name, size_t length, bool previous_check)
    {
        DEBUG_TRACE("Patched handler: name = %s", name);
        for (auto& glob : disabled_names)
        {
            if (glob_match(name, glob.c_str()))
            {
                DEBUG_TRACE("Patched handler: Matched disabled name \"%s\"", glob.c_str());
                return false;
            }
        }
        if (previous_check)
            return true;
        for (auto& glob : enabled_names)
        {
            if (glob_match(name, glob.c_str()))
            {
                DEBUG_TRACE("Patched handler: Matched enabled name \"%s\"", glob.c_str());
                return true;
            }
        }
        return false;
    }
}

namespace
{
#ifdef _DEBUG
    DllType determineDllType(const wchar_t* dllFilename)
    {
        DEBUG_TRACE(L"determineDllType : filename=\"%s\"", dllFilename);
        return DllType::Version;
    }
#endif

    bool loadGenuineDll(DllType dllType, const wchar_t* systemDirectory)
    {
        switch(dllType)
        {
        case DllType::Version:
            return version_dll::loadGenuineDll(systemDirectory);
        default:
            return false;
        }
    }

}


namespace
{
    DllType dllType = DllType::Unknown;

    bool find_data(byte* memory, size_t size, const byte* pattern, size_t length, byte*& data)
    {
        if (size >= length)
        {
            const byte* last_byte = memory + size - length;
            for (; memory <= last_byte; memory++)
            {
                if (!memcmp(memory, pattern, length))
                {
                    data = memory;
                    return true;
                }
            }
        }
        data = nullptr;
        return false;
    }

    wchar_t* mergeWChar(wchar_t* dest, const wchar_t* source)
    {
        const size_t size = (dest ? wcslen(dest) : 0) + wcslen(source) + 1;
        wchar_t* newdest = static_cast<wchar_t*>(malloc(size * sizeof(wchar_t)));
        if (!newdest)
            return nullptr;
        if (dest)
            wcscpy_s(newdest, size, dest);
        else
            newdest[0] = 0;
        wcscat_s(newdest, size, source);
        return newdest;
    }

    void read_config()
    {
        PWSTR rawPath = nullptr;
        const HRESULT hr = SHGetKnownFolderPath(FOLDERID_RoamingAppData, 0, nullptr, &rawPath);
        std::unique_ptr<wchar_t, decltype(&CoTaskMemFree)> path(rawPath, CoTaskMemFree);
        if (FAILED(hr))
        {
            DEBUG_TRACE("Config directory not found: error = %lux", hr);
            return;
        }
        if (!path)
        {
            DEBUG_TRACE("SHGetKnownFolderPath succeeded without returning a path");
            return;
        }

        wchar_t* confpath = mergeWChar(path.get(), L"\\" CONF_DIR L"\\" CONF_FILE);
        if (!confpath)
        {
            DEBUG_TRACE("Unable to allocate config path");
            return;
        }
        DEBUG_TRACE("Config file = %ls", confpath);
        std::ifstream conffile(confpath);
        free(confpath);
        if (conffile)
        {
            std::string line;
            while (std::getline(conffile, line))
            {
                if (line.empty())
                    continue;
                std::ranges::transform(
                    line,
                    line.begin(),
                    [](const char v) { return static_cast<char>(std::tolower(static_cast<unsigned char>(v))); }
                );
                switch (line[0])
                {
                case ';':
                    continue;
                case '-':
                    disabled_names.emplace_back(line.substr(1));
                    break;
                default:
                    enabled_names.emplace_back(line);
                    break;
                }
            }
            enabled_names.shrink_to_fit();
            disabled_names.shrink_to_fit();
        }
    }

    bool init(HMODULE hModule) {
        DEBUG_TRACE(L"init : begin");

        wchar_t systemDirectory[MAX_PATH + 1]{};
        const UINT systemDirectoryCapacity = static_cast<UINT>(std::size(systemDirectory));
        const UINT systemDirectoryLength = GetSystemDirectoryW(systemDirectory, systemDirectoryCapacity);
        if (systemDirectoryLength == 0)
        {
            DEBUG_TRACE(L"GetSystemDirectoryW failed: error = %lu", GetLastError());
            return false;
        }
        if (systemDirectoryLength >= systemDirectoryCapacity)
        {
            DEBUG_TRACE(L"GetSystemDirectoryW path too long: required characters = %u", systemDirectoryLength);
            return false;
        }
        DEBUG_TRACE(L"init : systemDirectory=\"%s\"", systemDirectory);

#ifdef _DEBUG
        {
            wchar_t moduleFullpathFilename[MAX_PATH + 1]{};
            const DWORD modulePathCapacity = static_cast<DWORD>(std::size(moduleFullpathFilename));
            const DWORD modulePathLength = GetModuleFileNameW(hModule, moduleFullpathFilename, modulePathCapacity);
            if (modulePathLength == 0)
            {
                DEBUG_TRACE(L"GetModuleFileNameW failed: error = %lu", GetLastError());
                return false;
            }
            if (modulePathLength >= modulePathCapacity)
            {
                DEBUG_TRACE(L"GetModuleFileNameW returned a truncated module path");
                return false;
            }
            DEBUG_TRACE(L"init : moduleFullpathFilename=\"%s\"", moduleFullpathFilename);

            wchar_t fname[_MAX_FNAME + 1]{};
            wchar_t drive[_MAX_DRIVE + 1]{};
            wchar_t dir[_MAX_DIR + 1]{};
            wchar_t ext[_MAX_EXT + 1]{};
            const errno_t splitResult = _wsplitpath_s(moduleFullpathFilename, drive, dir, fname, ext);
            if (splitResult != 0)
            {
                DEBUG_TRACE(L"_wsplitpath_s failed: error = %d", splitResult);
                return false;
            }
            DEBUG_TRACE(L"init : fname=\"%s\"", fname);

            dllType = determineDllType(fname);
            DEBUG_TRACE(L"init : dllType=%d", dllType);
        }
#else
        dllType = DllType::Version;
#endif

        if (!loadGenuineDll(dllType, systemDirectory))
        {
            DEBUG_TRACE(L"Unable to load genuine DLL or resolve its required exports");
            return false;
        }

        HMODULE pinnedModule = nullptr;
        if (!GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
            reinterpret_cast<LPCWSTR>(hModule),
            &pinnedModule))
        {
            const DWORD error = GetLastError();
            DEBUG_TRACE(L"Unable to pin proxy DLL: error = %lu; genuine DLL remains loaded until process exit", error);
            return false;
        }

        WCHAR exePath[MAX_PATH + 1];
        const DWORD exePathCapacity = static_cast<DWORD>(std::size(exePath));
        const DWORD exePathLen = GetModuleFileNameW(nullptr, exePath, exePathCapacity);
        if (exePathLen == 0)
        {
            DEBUG_TRACE("GetModuleFileName: error = %lux", GetLastError());
        }
        else if (exePathLen >= exePathCapacity)
        {
            DEBUG_TRACE("GetModuleFileName: executable path is too long");
        }
        else
        {
            DEBUG_TRACE("Exe path is %ls", exePath);
            DWORD exeNameOffset = 0;
            for (DWORD i = 0; i < exePathLen; ++i)
            {
                if (exePath[i] == L'\\' || exePath[i] == L'/')
                    exeNameOffset = i + 1;
            }
            const size_t exeNameLength = exePathLen - exeNameOffset;
            constexpr size_t processNameLength = std::size(logioptions_agent_process_name) - 1;
            const wchar_t* exeName = exePath + exeNameOffset;
            if (exeNameLength == processNameLength && _wcsicmp(exeName, logioptions_agent_process_name) == 0)
            {
                read_config();

                bool found = false;

                MEMORY_BASIC_INFORMATION mbi;

                for (byte* addr = nullptr; VirtualQuery(addr, &mbi, sizeof mbi); addr += mbi.RegionSize)
                {
                    if (mbi.State == MEM_COMMIT && mbi.Protect != PAGE_NOACCESS && (mbi.Protect & code_memory_protection) != 0)
                    {
                        DEBUG_TRACE("Address: %p (Protect: %lx)", addr, mbi.Protect);
                        byte* memory = static_cast<byte*>(mbi.BaseAddress);
                        const size_t bytes_count = mbi.RegionSize;

                        size_t target_code_size;
                        void (*injected_handler)();
                        byte* found_addr;
                        size_t count;
                        byte* hook_address;
                        size_t hook_code_size;
                        if (find_data(memory, bytes_count, logioptions_target_code_V206_V300, target_code_size = sizeof logioptions_target_code_V206_V300, found_addr))
                        {
                            found = true;
                            DEBUG_TRACE("Found pattern at %p", found_addr);
                            found_addr += target_code_size;
                            count = bytes_count - (found_addr - memory);
                            if (count > MAX_PATCH_CODE_DISP)
                                count = MAX_PATCH_CODE_DISP;
                            if (find_data(found_addr, count, logioptions_hook_code_V206_V310, sizeof logioptions_hook_code_V206_V310, found_addr))
                            {
                                injected_handler = injected_handler_V206_V310;
                                hook_address = found_addr;
                                hook_code_size = sizeof logioptions_hook_code_V206_V310;
                                found_addr += hook_code_size;
                            }
                            else if (find_data(found_addr, count, logioptions_hook_code_V300, sizeof logioptions_hook_code_V300, found_addr))
                            {
                                injected_handler = injected_handler_V300;
                                hook_address = found_addr;
                                hook_code_size = sizeof logioptions_hook_code_V300;
                                found_addr += hook_code_size;
                            }
                            else
                            {
                                injected_handler = nullptr;
                                hook_address = nullptr;
                                hook_code_size = 0;
                            }
                        }
                        else
                        {
                            const byte* hook_code;
                            size_t target_code_size;

                            if (find_data(memory, bytes_count, logioptions_target_code_V194, target_code_size = sizeof logioptions_target_code_V194, found_addr))
                            {
                                injected_handler = injected_handler_V194;
                                hook_code = logioptions_hook_code_V194;
                                hook_code_size = sizeof logioptions_hook_code_V194;
                            }
                            else if (find_data(memory, bytes_count, logioptions_target_code_V186, target_code_size = sizeof logioptions_target_code_V186, found_addr))
                            {
                                injected_handler = injected_handler_V186;
                                hook_code = logioptions_hook_code_V186;
                                hook_code_size = sizeof logioptions_hook_code_V186;
                            }
                            else if (find_data(memory, bytes_count, logioptions_target_code_V168, target_code_size = sizeof logioptions_target_code_V168, found_addr))
                            {
                                injected_handler = injected_handler_V168;
                                hook_code = logioptions_hook_code_V168;
                                hook_code_size = sizeof logioptions_hook_code_V168;
                            }
                            else if (find_data(memory, bytes_count, logioptions_target_code_V146, target_code_size = sizeof logioptions_target_code_V146, found_addr))
                            {
                                injected_handler = injected_handler_V146;
                                hook_code = logioptions_hook_code_V146;
                                hook_code_size = sizeof logioptions_hook_code_V146;
                            }
                            else if (find_data(memory, bytes_count, logioptions_target_code_V100, target_code_size = sizeof logioptions_target_code_V100, found_addr))
                            {
                                injected_handler = injected_handler_V100;
                                hook_code = logioptions_hook_code_V100;
                                hook_code_size = sizeof logioptions_hook_code_V100;
                            }
                            else
                                continue;

                            found = true;
                            DEBUG_TRACE("Found pattern at %p", found_addr);
                            found_addr += target_code_size;
                            count = bytes_count - (found_addr - memory);
                            if (count > MAX_PATCH_CODE_DISP)
                                count = MAX_PATCH_CODE_DISP;
                            if (find_data(found_addr, count, hook_code, hook_code_size, found_addr))
                            {
                                hook_address = found_addr;
                                found_addr += hook_code_size;
                            }
                            else
                            {
                                hook_address = nullptr;
                                hook_code_size = 0;
                            }
                        }

                        if (hook_address)
                        {
                            DEBUG_TRACE("Found code to patch at %p", hook_address);
                            original_jump_address = found_addr;
                            DWORD oldProtect;
                            if (!VirtualProtect(hook_address, hook_code_size, PAGE_EXECUTE_READWRITE, &oldProtect))
                            {
                                DEBUG_TRACE("VirtualProtectEx: error = %lux", GetLastError());
                                break;
                            }
                            const bool result = InstallAllocateHook(hook_address, hook_code_size, injected_handler);
                            DWORD ignoredProtect;
                            if (!VirtualProtect(hook_address, hook_code_size, oldProtect, &ignoredProtect))
                                DEBUG_TRACE("Unable to restore code protection: error = %lux", GetLastError());
                            if (result)
                                DEBUG_TRACE("Injected code at %p", hook_address);
                            else
                                DEBUG_TRACE("Unable to inject code at %p", hook_address);
                        }
                        else
                        {
                            DEBUG_TRACE("Not found code to patch or already patched");
                        }
                        break;
                    }
                    /*
                    else
                    {
                        DEBUG_TRACE("Skipping address: %p (Protect: %lx)", addr, mbi.Protect);
                    }
                    */
                }
                if (!found)
                {
                    DEBUG_TRACE("Code pattern not found");
                }
            }
        }

        DEBUG_TRACE(L"init : end");
        return true;
    }

}


BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID reserved)
{
    switch(ul_reason_for_call)
    {
    case DLL_PROCESS_ATTACH:
        DEBUG_TRACE(L"DLL_PROCESS_ATTACH (hModule=%p) : begin", hModule);
        if (!DisableThreadLibraryCalls(hModule))
            DEBUG_TRACE(L"DisableThreadLibraryCalls failed: error = %lu", GetLastError());
        if (!init(hModule))
        {
            DEBUG_TRACE(L"DLL_PROCESS_ATTACH (hModule=%p) : init failed", hModule);
            return FALSE;
        }
        DEBUG_TRACE(L"DLL_PROCESS_ATTACH (hModule=%p) : end", hModule);
        break;

    case DLL_PROCESS_DETACH:
        DEBUG_TRACE(L"DLL_PROCESS_DETACH (hModule=%p) : begin", hModule);
        if (reserved != nullptr)
            DEBUG_TRACE(L"Process terminating; Windows will release loaded modules");
        else
            DEBUG_TRACE(L"Unexpected detach; proxy was pinned for process lifetime");
        DEBUG_TRACE(L"DLL_PROCESS_DETACH (hModule=%p) : end", hModule);
        break;

    case DLL_THREAD_ATTACH:
    case DLL_THREAD_DETACH:
    default:
        break;
    }

    return TRUE;
}
