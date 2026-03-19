#include <Windows.h>

#include "utils.h"

VOID helpPanel() {
    printf("\nUsage: pewalk.exe [OPTIONS] <pe_file>\n\n");

    printf("Default mode:\n");
    printf("  Runs all standard parsing options except the Base Relocation Table if no option is specified.\n\n");

    printf("Options:\n");
    printf("  -dh    Parse DOS Header\n");
    printf("  -rh    Parse Rich Header\n");
    printf("  -nh    Parse NT Headers\n");
    printf("  -sh    Parse Section Headers\n");
    printf("  -it    Parse Import Directory (IAT & dependencies)\n");
    printf("  -et    Parse Export Directory Table (EAT, ENT, EOT)\n");
    printf("  -br    Parse Base Relocation Table (large output; excluded from default mode)\n");
    printf("  -h | --help     Show this help panel\n\n");

    printf("Examples:\n");
    printf("  pewalk.exe Downloader.exe\n");
    printf("  pewalk.exe -it malware.exe\n");
    printf("  pewalk.exe -et C:\\Windows\\System32\\kernel32.dll\n");
    printf("  pewalk.exe -br C:\\Windows\\System32\\calc.exe\n\n");
}
