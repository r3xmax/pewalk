#pragma once

#include <Windows.h>

VOID ParseNtHeaders32(LPVOID pFileAddress);
VOID ParseImportTable32(LPVOID pFileAddress);
VOID ParseExportTable32(LPVOID pFileAddress);
VOID ParseBaseReloc32(LPVOID pFileAddress);