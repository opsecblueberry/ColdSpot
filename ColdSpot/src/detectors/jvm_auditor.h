#pragma once
#include "core/types.h"

namespace gc {

void RunJvmAuditor(const TargetProcess& target, std::vector<Finding>& findings);

}
