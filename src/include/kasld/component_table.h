// This file is part of KASLD - https://github.com/bcoles/kasld
//
// The built-in component table: the components linked into this binary, the
// entry point of each, and the metadata and explanation a component in a
// directory carries in its .kasld_meta and .kasld_explain ELF sections.
//
// A component is a process, not a function call, in both layouts. Where the
// components live in a directory the orchestrator executes a file; where they
// are linked in, it re-executes itself and the child reaches the component
// through this table. The isolation, the timeout and the kill are the same
// mechanism either way, so a technique cannot behave differently depending on
// which layout shipped it.
//
// The table is generated from the component SOURCES at build time, never from
// whatever objects happen to be present: an object outlives a renamed or
// deleted source the way an orphaned binary outlives one in a component
// directory, and linking it in would keep running a technique the tree no
// longer carries.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_COMPONENT_TABLE_H
#define KASLD_COMPONENT_TABLE_H

struct kasld_builtin_component {
  const char *name;
  int (*entry)(int, char **);
  const char *meta;    /* KASLD_META text; never NULL */
  const char *explain; /* KASLD_EXPLAIN text, or NULL where none is declared */
};

extern const struct kasld_builtin_component kasld_builtin_components[];
extern const int kasld_builtin_component_count;

#endif /* KASLD_COMPONENT_TABLE_H */
