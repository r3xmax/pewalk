# PE Parser
Tool designed to extract useful information from PE (Portable Executable) files.

This project helps to understand the low-level structure of Windows executables.

# Description
Extract information from the following structures:
- DOS Header (IMAGE_DOS_HEADER)
- Rich Header (undocumented)
- NT Headers
- Section Headers
- Data Directories:
  - Import Directory (IAT & dependencies)
  - Export Directory Table (EAT, ENT, EOT)
  - Base Relocation Table

# Acknowledgments
Resources and references used to learn about the PE format and develop this parser:

* [0xRick's Windows Internals](https://0xrick.github.io/win-internals/pe8/) - Reference for the undocumented Rich Header structures.
* [RichHeaderResearch / RichPE](https://github.com/RichHeaderResearch/RichPE/blob/master/rich.py) - Database used to map Product IDs and Build IDs to their specific compiler environments.
