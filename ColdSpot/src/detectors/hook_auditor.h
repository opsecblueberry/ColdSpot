#pragma once
#include "core/types.h"

namespace gc {

void RunHookAuditor(const TargetProcess& target, std::vector<Finding>& findings);

}
