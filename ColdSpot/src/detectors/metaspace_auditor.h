#pragma once
#include "core/types.h"

namespace gc {

void RunMetaspaceAuditor(const TargetProcess& target, std::vector<Finding>& findings);

}
