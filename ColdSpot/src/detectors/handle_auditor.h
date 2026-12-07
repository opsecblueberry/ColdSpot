#pragma once
#include "core/types.h"

namespace gc {

void RunCrossProcessHandleAuditor(const TargetProcess& target, std::vector<Finding>& findings);

}
