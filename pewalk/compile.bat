@echo off
if not exist x64 mkdir x64
cl *.c .\parsers\*.c .\loader\*.c /Fex64\pewalk.exe /Fox64\