/* GUI-subsystem EXE test payload: exercises the RunPE path with no console. */
#include <windows.h>

static void WriteMarker(void)
{
    char tmp[MAX_PATH] = {0}, path[MAX_PATH] = {0};
    DWORD w = 0;
    GetTempPathA(MAX_PATH, tmp);
    wsprintfA(path, "%spolyengine_tests\\gui_%lu.txt", tmp, GetCurrentProcessId());

    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        const char msg[] = "POLYENGINE_GUI_OK\r\n";
        WriteFile(h, msg, sizeof(msg) - 1, &w, NULL);
        CloseHandle(h);
    }
}

int WINAPI WinMain(HINSTANCE hinst, HINSTANCE prev, LPSTR cmd, int show)
{
    (void)hinst; (void)prev; (void)cmd; (void)show;
    WriteMarker();
    return 0;
}
