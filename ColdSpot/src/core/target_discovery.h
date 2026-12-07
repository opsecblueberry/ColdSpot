#pragma once
#include "core/types.h"

namespace gc {

std::vector<TargetProcess> DiscoverMinecraftTargets(DWORD specificPid = 0);
void CloseTargetProcess(TargetProcess& target);

}
