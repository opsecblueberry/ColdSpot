#pragma once
#include "core/types.h"

namespace gc {

void RunAntiCleaningAuditor(const TargetProcess& target, std::vector<Finding>& findings);

}
