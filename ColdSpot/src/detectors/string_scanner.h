#pragma once
#include "core/types.h"

namespace gc {

void RunOptionalStringScanner(
    const TargetProcess& target,
    const std::wstring& rulesFilePath,
    std::vector<Finding>& findings);

}
