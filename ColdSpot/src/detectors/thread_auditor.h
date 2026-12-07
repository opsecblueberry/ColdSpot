#pragma once
#include "core/types.h"

namespace gc {

void RunThreadAndModuleAuditor(const TargetProcess& target, std::vector<Finding>& findings);

}
