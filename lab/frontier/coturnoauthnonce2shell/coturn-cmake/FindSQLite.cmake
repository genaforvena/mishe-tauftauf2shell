# Local lab shim: coturn's CMake asks for find_package(SQLite), but CMake
# ships FindSQLite3. Provide the legacy target name SQLite::sqlite.
find_path(SQLITE_INCLUDE_DIR NAMES sqlite3.h)
find_library(SQLITE_LIBRARY NAMES sqlite3)

if(SQLITE_INCLUDE_DIR AND SQLITE_LIBRARY)
  set(SQLite_FOUND TRUE)
  if(NOT TARGET SQLite::sqlite)
    add_library(SQLite::sqlite UNKNOWN IMPORTED)
    set_target_properties(SQLite::sqlite PROPERTIES
      IMPORTED_LOCATION "${SQLITE_LIBRARY}"
      INTERFACE_INCLUDE_DIRECTORIES "${SQLITE_INCLUDE_DIR}")
  endif()
else()
  set(SQLite_FOUND FALSE)
endif()

mark_as_advanced(SQLITE_INCLUDE_DIR SQLITE_LIBRARY)
