#pragma once
#include "core/types.h"

namespace gc {

void InitConsole(bool noColor = false);
void PrintBanner();
void PrintUsage();
void PrintTargetHeader(const TargetProcess& target, bool verbose);
void PrintPhaseStatus(int idx, int total, const wchar_t* name, size_t newFindings);
void PrintFindingsSummary(const TargetProcess& target, const std::vector<Finding>& findings, bool verbose, bool italian);
bool ExportJsonReport(const std::wstring& outPath, const TargetProcess& target, const std::vector<Finding>& findings);

}
