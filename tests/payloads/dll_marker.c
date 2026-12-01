/* DLL test payload.
 * DllMain writes one marker; the exports write another so the harness can tell
 * apart "DllMain ran" from "--export was invoked" and from "--arg arrived". */
#include <windows.h>

static void WriteMarker(const char* tag)
{
    char tmp[MAX_PATH] = {0}, path[MAX_PATH] = {0};
    DWORD w = 0;
    GetTempPathA(MAX_PATH, tmp);
    wsprintfA(path, "%spolyengine_tests\\dll_%s_%lu.txt", tmp, tag, GetCurrentProcessId());

    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        const char msg[] = "POLYENGINE_DLL_OK\r\n";
        WriteFile(h, msg, sizeof(msg) - 1, &w, NULL);
        CloseHandle(h);
    }
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved)
{
    (void)hinst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH)
        WriteMarker("dllmain");
    return TRUE;
}

__declspec(dllexport) void Start(void)
{
    WriteMarker("start");
}

__declspec(dllexport) void StartArg(const char* arg)
{
    WriteMarker(arg && *arg ? arg : "noarg");
}
