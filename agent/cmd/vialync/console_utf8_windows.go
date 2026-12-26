//go:build windows

// console_utf8_windows.go switches the Windows console to the UTF-8 code page (65001) at process start,
// so Chinese (and any non-ASCII) text printed by the CLI renders as real characters instead of mojibake.
//
// Background: traditional cmd.exe and Windows PowerShell 5 default their console to the OEM code page
// (936/GBK on Simplified-Chinese Windows). Go compiles string literals as raw UTF-8 bytes and writes them
// straight to stdout/stderr; a GBK console then mis-decodes them into garbage. Telling the console to use
// code page 65001 makes it interpret those bytes as UTF-8.
//
// This only changes how the console decodes/encodes its stream: redirected output (`vialync status > a.txt`)
// still receives the raw UTF-8 bytes from Go and is unaffected, and a process with no attached console
// (GUI/double-click launch) simply gets a harmless failure from the API calls below.

package main

import "golang.org/x/sys/windows"

// utf8CodePage is the Windows code page identifier for UTF-8.
const utf8CodePage = 65001

// enableUTF8Console switches this process's console input and output to UTF-8. Both directions are set so
// that interactive input the user types (device names, security passwords) is also decoded as UTF-8 rather
// than GBK. Failures are ignored: they only mean there is no console to switch (GUI/redirected launch).
func enableUTF8Console() {
	_ = windows.SetConsoleOutputCP(utf8CodePage)
	_ = windows.SetConsoleCP(utf8CodePage)
}
