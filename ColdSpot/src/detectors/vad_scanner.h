#pragma once
#include "core/types.h"

namespace gc {

void RunVadScanner(const TargetProcess& target, std::vector<Finding>& findings);

}
