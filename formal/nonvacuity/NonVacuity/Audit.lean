/-
  NonVacuity.Audit: the axioms of the witnesses `Negative.lean` accepts. The
  rejections there are pinned by `#guard_msgs`, so the build fails if
  `#nonvacuity` stops refusing them.
-/
import NonVacuity.Good
import NonVacuity.Negative

#print axioms NvGood.h_inhabited
#print axioms NvGood.hg_inhabited
#print axioms NvGood.c_inhabited
#print axioms NvGood.e_inhabited
#print axioms NvGood.pack_inhabited
#print axioms NvGood.env_inhabited

-- the mechanism itself declares no hypothesis; the library root must pass
#nonvacuity NonVacuity
