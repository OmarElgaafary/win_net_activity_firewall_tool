#include <windows.h>
#include <stdio.h>

// docs : https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-openprocess

int getExecutablePathFromPID(DWORD pid, wchar_t* out_path, DWORD MAX_CHARS) {
	if (!out_path || MAX_CHARS == 0) {
		printf("Invalid output path buffer provided.\n");
		return 1;
	}

	/*
	HANDLE OpenProcess(
	  [in] DWORD dwDesiredAccess,
	  [in] BOOL  bInheritHandle,
	  [in] DWORD dwProcessId
	);
	*/

	HANDLE hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);

	if (!hProcess) {
		printf("Failed to open process with PID %lu. Error code: %lu\n", pid, GetLastError());
		return 1;
	}

	DWORD size = MAX_CHARS;
	BOOL success = QueryFullProcessImageNameW(hProcess, 0, out_path, &size);
	CloseHandle(hProcess);

	return 0;
}