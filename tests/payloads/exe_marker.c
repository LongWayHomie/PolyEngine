/* Console EXE test payload.
 * Writes a marker file with the expected content and prints to stdout, so the
 * harness can verify that RunPE + console setup + CRT all worked. */
#include <windows.h>
#include <stdio.h>

static void WriteMarker(const char* tag)
{
    char tmp[MAX_PATH] = {0}, path[MAX_PATH] = {0};
    DWORD w = 0;
    GetTempPathA(MAX_PATH, tmp);
    wsprintfA(path, "%spolyengine_tests\\exe_%s_%lu.txt", tmp, tag, GetCurrentProcessId());

    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        const char msg[] = "POLYENGINE_EXE_OK\r\n";
        WriteFile(h, msg, sizeof(msg) - 1, &w, NULL);
        CloseHandle(h);
    }
}

int main(int argc, char** argv)
{
    (void)argc; (void)argv;
    WriteMarker("main");
    printf("POLYENGINE_EXE_STDOUT\n");
    fflush(stdout);
    return 42;
}
