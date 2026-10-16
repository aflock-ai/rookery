# Fixed per-run tracing cost: the wrapped command does nothing, so everything measured is cilock starting,
# attaching, detaching and finalizing. Subtract it from a build to get the part that scales with work.
setup() { :; }
run() { true; }
