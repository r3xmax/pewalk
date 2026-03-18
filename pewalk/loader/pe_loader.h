#pragma once

#include <Windows.h>

#define ARCH_32 0x10B
#define ARCH_64 0x20B

HANDLE GetFileHandle(LPWSTR PeFilePath);
LPVOID GetFileAddress(HANDLE hPeFile);
BOOL IsPEFile(LPVOID pFileAddress);
WORD GetPEArchitecture(LPVOID pFileAddress);
