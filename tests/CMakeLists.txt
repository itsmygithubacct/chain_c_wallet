# One test executable per tests/test_*.c, linked against ccw_core.
file(GLOB TEST_SRCS CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/test_*.c)
foreach(t ${TEST_SRCS})
  get_filename_component(name ${t} NAME_WE)
  add_executable(${name} ${t})
  target_link_libraries(${name} PRIVATE ccw_core)
  add_test(NAME ${name} COMMAND ${name})
endforeach()
