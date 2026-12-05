#include <stdlib.h>
#include <wchar.h>
#include <windows.h>

#pragma comment(lib, "Version.lib")

typedef struct ProcessData {
	wchar_t* pid;
	wchar_t* exePath;
	wchar_t* appName;
	wchar_t* appVersion;
	wchar_t* publisherName;
	wchar_t* fileDescription;
} ProcessMetaData;

ProcessMetaData getProcessMetaData(const wchar_t* execPath) {
	ProcessMetaData metaData = { 0 };

	if (!execPath)
		return metaData;

	metaData.exePath = _wcsdup(execPath);

	DWORD verSize = GetFileVersionInfoSizeW(execPath, NULL);
	if (verSize == 0)
		return metaData;

	char* verData = (char*)malloc(verSize);
	if (verData == NULL)
		return metaData;

	if (GetFileVersionInfoW(execPath, 0, verSize, verData)) {
		WORD lang = 0x0409, codePage = 0x04b0; // Fallback: US English / Unicode

		struct LANGANDCODEPAGE {
			WORD wLanguage;
			WORD wCodePage;
		} *lpTranslate;
		UINT cbTranslate = 0;

		if (VerQueryValueW(verData, L"\\VarFileInfo\\Translation", (LPVOID*)&lpTranslate, &cbTranslate) && cbTranslate >= sizeof(struct LANGANDCODEPAGE)) {
			lang = lpTranslate[0].wLanguage;
			codePage = lpTranslate[0].wCodePage;
		}

		const wchar_t* fields[] = {
			L"ProductName",
			L"ProductVersion",
			L"CompanyName",
			L"FileDescription"
		};

		for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
			WCHAR subBlock[64];
			swprintf_s(subBlock, 64, L"\\StringFileInfo\\%04x%04x\\%s", lang, codePage, fields[i]);

			LPWSTR buffer = NULL;
			UINT size = 0;
			if (VerQueryValueW(verData, subBlock, (LPVOID*)&buffer, &size) && size > 0) {
				switch (i) {
				case 0: metaData.appName = _wcsdup(buffer); break;
				case 1: metaData.appVersion = _wcsdup(buffer); break;
				case 2: metaData.publisherName = _wcsdup(buffer); break;
				case 3: metaData.fileDescription = _wcsdup(buffer); break;
				}
			}
		}
	}
	free(verData);

	return metaData;
}

void freeProcessMetaData(ProcessMetaData* metaData) {
	if (!metaData)
		return;

	free(metaData->pid);
	free(metaData->exePath);
	free(metaData->appName);
	free(metaData->appVersion);
	free(metaData->publisherName);
	free(metaData->fileDescription);

	metaData->pid = NULL;
	metaData->exePath = NULL;
	metaData->appName = NULL;
	metaData->appVersion = NULL;
	metaData->publisherName = NULL;
	metaData->fileDescription = NULL;
}
