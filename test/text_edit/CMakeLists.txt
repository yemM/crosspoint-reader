add_executable(TextEditTest
  TextBufferTest.cpp
  LineBreakerTest.cpp
  KeyLayoutTest.cpp
  ReplacerTest.cpp
  ${REPO_ROOT}/lib/TextEdit/TextBuffer.cpp
  ${REPO_ROOT}/lib/TextEdit/LineBreaker.cpp
  ${REPO_ROOT}/lib/TextEdit/KeyLayout.cpp
  ${REPO_ROOT}/lib/TextEdit/Replacer.cpp
)

target_include_directories(TextEditTest PRIVATE
  ${REPO_ROOT}/lib/TextEdit
  ${REPO_ROOT}/lib/Memory
)

target_link_libraries(TextEditTest PRIVATE
  crosspoint_test_common
  GTest::gtest_main
)

gtest_discover_tests(TextEditTest)
