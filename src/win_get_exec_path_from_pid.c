#include <windows.h>
#include <stdio.h>

// docs : https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-openprocess

int getExecutablePathFromPID(DWORD pid, wchar_t* out_path, DWORD MAX_CHARS) {
	if (!out_path || MAX_CHARS == 0)
		return 1;

	out_path[0] = L'\0';

	HANDLE hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
	if (!hProcess)
		return 1;

	DWORD size = MAX_CHARS;
	BOOL success = QueryFullProcessImageNameW(hProcess, 0, out_path, &size);
	CloseHandle(hProcess);

	return success ? 0 : 1;
}
