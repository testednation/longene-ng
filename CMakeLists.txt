cmake_minimum_required(VERSION 3.20)
project(longene-ng VERSION 2.2.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_C_STANDARD 11)

option(LONGENE_SANITIZERS "Build with ASan+UBSan" OFF)
option(LONGENE_BUILD_TESTS "Build unit tests" ON)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

add_compile_options(-Wall -Wextra -Wpedantic)
if(LONGENE_SANITIZERS)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()

add_library(longene_common
  src/common/classify.cpp
  src/common/pe.cpp
  src/common/usb_sysfs.cpp
  src/common/irp.cpp
  src/common/synthetic.cpp
  src/common/memory.cpp
  src/common/sha256.cpp
  src/common/inf.cpp
  src/common/store.cpp
  src/common/loader.cpp
  src/common/broker.cpp
  src/common/urb.cpp
  src/common/usbfs.cpp
  src/common/wine_gaps.cpp
  src/common/sandbox.cpp
  src/common/kmdf.cpp
  src/common/ipc.cpp
  src/common/tiers.cpp
  src/common/compat.cpp
  src/common/software_dongle.cpp
  src/common/installer.cpp
  src/common/service_shim.cpp
  src/common/daemon.cpp
  src/common/supervisor.cpp
  src/common/host_ipc.cpp
  src/common/dispatch.cpp
  src/common/serial.cpp
  src/common/kernel.cpp
)
target_include_directories(longene_common PUBLIC include)

add_executable(longenectl tools/longenectl/main.cpp wine-client/device_client.c)
target_link_libraries(longenectl PRIVATE longene_common)

add_executable(longened broker/main.cpp)
target_link_libraries(longened PRIVATE longene_common)

add_executable(longene-host host/main.cpp)
target_link_libraries(longene-host PRIVATE longene_common)

if(LONGENE_BUILD_TESTS)
  enable_testing()
  add_executable(longene-tests tests/test_classify.cpp tests/test_pe.cpp tests/test_irp.cpp tests/test_kernel.cpp tests/test_memory.cpp tests/test_inf.cpp tests/test_loader.cpp tests/test_broker.cpp tests/test_urb.cpp tests/test_sandbox_kmdf.cpp tests/test_ipc.cpp tests/test_wine_client.cpp wine-client/device_client.c tests/test_fuzz.cpp tests/test_tiers.cpp tests/test_compat.cpp tests/test_software_dongle.cpp tests/test_installer.cpp tests/test_service_shim.cpp tests/test_daemon.cpp tests/test_supervisor.cpp tests/test_host_ipc.cpp tests/test_dispatch.cpp tests/test_serial.cpp)
  target_link_libraries(longene-tests PRIVATE longene_common)
  # Tests use assert() with side effects; keep them live in release builds.
  target_compile_options(longene-tests PRIVATE -UNDEBUG)
  add_test(NAME longene-tests COMMAND longene-tests)
endif()

install(TARGETS longenectl longened longene-host RUNTIME DESTINATION bin)
