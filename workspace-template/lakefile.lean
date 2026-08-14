import Lake
open Lake DSL

package «pmwFrontierResearch»

require mathlib from "/Users/ycz/Documents/loogle/.lake/packages/mathlib"

lean_lib Research where
  globs := #[.andSubmodules `Research]
