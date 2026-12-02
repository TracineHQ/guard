---
description: In-process invocation of each hook's decide() on a given bash command.
argument-hint: "<command>"
allowed-tools: "Bash(guard test *)"
disable-model-invocation: true
---

# /guard:test

Invoke each Bash-surface hook's `decide()` directly on the supplied command
and print what each hook would decide. No log access, no subprocess. A hook
the plugin does not wire (`credential_check` in 2.0.0) still runs here and
is labeled `wired_by_plugin: false`.

```!
guard test "$ARGUMENTS"
```

Display the output above to the user verbatim.
