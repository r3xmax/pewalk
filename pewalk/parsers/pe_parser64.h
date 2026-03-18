#pragma once

#include <Windows.h>

VOID ParseNtHeaders64(LPVOID pFileAddress);
VOID ParseImportTable64(LPVOID pFileAddress);
VOID ParseExportTable64(LPVOID pFileAddress);
VOID ParseBaseReloc64(LPVOID pFileAddress);