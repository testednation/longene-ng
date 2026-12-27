cmake_minimum_required(VERSION 3.20)
project(longene-ng VERSION 4.3.2 LANGUAGES C CXX)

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
  src/common/vfio.cpp
  src/common/compat.cpp
  src/common/software_dongle.cpp
  src/common/installer.cpp
  src/common/service_shim.cpp
  src/common/daemon.cpp
  src/common/supervisor.cpp
  src/common/host_ipc.cpp
  src/common/dispatch.cpp
  src/common/serial.cpp
  src/common/vm.cpp
  src/common/gui.cpp
  src/common/wine_installer.cpp
  src/common/app_library.cpp
  src/common/usb_setup.cpp
  src/common/trace.cpp
  src/common/hw_backends.cpp
  src/common/registry.cpp
  src/common/net_relay.cpp
  src/common/webview2.cpp
  src/common/msix.cpp
  src/common/bottles.cpp
  src/common/subsystems.cpp
  src/common/kernel.cpp
)
target_include_directories(longene_common PUBLIC include)
# zlib gives deflate ZIP entries in the installer extractor. Without
# it the extractor still handles stored entries and says so plainly.
find_package(ZLIB QUIET)
if(ZLIB_FOUND)
  target_link_libraries(longene_common PUBLIC ZLIB::ZLIB)
  target_compile_definitions(longene_common PRIVATE LONGENE_HAVE_ZLIB=1)
endif()

add_executable(longenectl tools/longenectl/main.cpp wine-client/device_client.c)
target_link_libraries(longenectl PRIVATE longene_common)

add_executable(longened broker/main.cpp)
target_link_libraries(longened PRIVATE longene_common)

add_executable(longene-host host/main.cpp)
target_link_libraries(longene-host PRIVATE longene_common)

# Wine-side PE shim DLLs + launchers (64-bit and 32-bit): built automatically
# when mingw-w64 is present so `plugwine run <app.exe>` transparently routes
# CreateFile/ReadFile/WriteFile/DeviceIoControl/WinUSB/HID/SetupAPI/WinSCard calls.
find_program(LONGENE_MINGW64_GCC x86_64-w64-mingw32-gcc)
if(LONGENE_MINGW64_GCC)
  add_custom_command(
    OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/longene_wine.dll
    COMMAND ${LONGENE_MINGW64_GCC} -O2 -Wall -Wextra -shared
            ${CMAKE_CURRENT_SOURCE_DIR}/wine-client/longene_wine.c
            ${CMAKE_CURRENT_SOURCE_DIR}/wine-client/subsys_shim.c
            -o ${CMAKE_CURRENT_BINARY_DIR}/longene_wine.dll -lws2_32
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/wine-client/longene_wine.c
            ${CMAKE_CURRENT_SOURCE_DIR}/wine-client/subsys_shim.c
            ${CMAKE_CURRENT_SOURCE_DIR}/wine-client/subsys_shim.h
    COMMENT "Building 64-bit Wine client + subsystem shim DLL (longene_wine.dll)"
  )
  add_custom_command(
    OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/longene_launcher.exe
    COMMAND ${LONGENE_MINGW64_GCC} -O2 -Wall -Wextra
            ${CMAKE_CURRENT_SOURCE_DIR}/wine-client/longene_launcher.c
            -o ${CMAKE_CURRENT_BINARY_DIR}/longene_launcher.exe -lshell32
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/wine-client/longene_launcher.c
    COMMENT "Building 64-bit Wine client launcher (longene_launcher.exe)"
  )
  add_custom_command(
    OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/winusb_longene.dll
    COMMAND ${LONGENE_MINGW64_GCC} -O2 -Wall -Wextra -shared
            ${CMAKE_CURRENT_SOURCE_DIR}/wine-client/winusb_shim.c
            -o ${CMAKE_CURRENT_BINARY_DIR}/winusb_longene.dll
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/wine-client/winusb_shim.c
    COMMENT "Building 64-bit WinUSB Wine shim DLL (winusb_longene.dll)"
  )
  add_custom_command(
    OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/hid_longene.dll
    COMMAND ${LONGENE_MINGW64_GCC} -O2 -Wall -Wextra -shared
            ${CMAKE_CURRENT_SOURCE_DIR}/wine-client/hid_shim.c
            -o ${CMAKE_CURRENT_BINARY_DIR}/hid_longene.dll
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/wine-client/hid_shim.c
    COMMENT "Building 64-bit HID Wine shim DLL (hid_longene.dll)"
  )
  add_custom_command(
    OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/setupapi_longene.dll
    COMMAND ${LONGENE_MINGW64_GCC} -O2 -Wall -Wextra -shared
            ${CMAKE_CURRENT_SOURCE_DIR}/wine-client/setupapi_shim.c
            -o ${CMAKE_CURRENT_BINARY_DIR}/setupapi_longene.dll -lws2_32
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/wine-client/setupapi_shim.c
    COMMENT "Building 64-bit SetupAPI Wine shim DLL (setupapi_longene.dll)"
  )
  add_custom_command(
    OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/winscard_longene.dll
    COMMAND ${LONGENE_MINGW64_GCC} -O2 -Wall -Wextra -shared
            ${CMAKE_CURRENT_SOURCE_DIR}/wine-client/winscard_shim.c
            -o ${CMAKE_CURRENT_BINARY_DIR}/winscard_longene.dll -lws2_32
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/wine-client/winscard_shim.c
    COMMENT "Building 64-bit WinSCard Wine shim DLL (winscard_longene.dll)"
  )
  add_custom_target(longene_wine_shim ALL
    DEPENDS ${CMAKE_CURRENT_BINARY_DIR}/longene_wine.dll
            ${CMAKE_CURRENT_BINARY_DIR}/longene_launcher.exe
            ${CMAKE_CURRENT_BINARY_DIR}/winusb_longene.dll
            ${CMAKE_CURRENT_BINARY_DIR}/hid_longene.dll
            ${CMAKE_CURRENT_BINARY_DIR}/setupapi_longene.dll
            ${CMAKE_CURRENT_BINARY_DIR}/winscard_longene.dll
  )
endif()

find_program(LONGENE_MINGW32_GCC i686-w64-mingw32-gcc)
if(LONGENE_MINGW32_GCC)
  add_custom_command(
    OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/longene_wine32.dll
    COMMAND ${LONGENE_MINGW32_GCC} -O2 -Wall -Wextra -shared -Wl,--kill-at
            ${CMAKE_CURRENT_SOURCE_DIR}/wine-client/longene_wine.c
            ${CMAKE_CURRENT_SOURCE_DIR}/wine-client/subsys_shim.c
            -o ${CMAKE_CURRENT_BINARY_DIR}/longene_wine32.dll -lws2_32
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/wine-client/longene_wine.c
            ${CMAKE_CURRENT_SOURCE_DIR}/wine-client/subsys_shim.c
            ${CMAKE_CURRENT_SOURCE_DIR}/wine-client/subsys_shim.h
    COMMENT "Building 32-bit Wine client + subsystem shim DLL (longene_wine32.dll)"
  )
  add_custom_command(
    OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/longene_launcher32.exe
    COMMAND ${LONGENE_MINGW32_GCC} -O2 -Wall -Wextra
            ${CMAKE_CURRENT_SOURCE_DIR}/wine-client/longene_launcher.c
            -o ${CMAKE_CURRENT_BINARY_DIR}/longene_launcher32.exe -lshell32
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/wine-client/longene_launcher.c
    COMMENT "Building 32-bit Wine client launcher (longene_launcher32.exe)"
  )
  add_custom_command(
    OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/winusb_longene32.dll
    COMMAND ${LONGENE_MINGW32_GCC} -O2 -Wall -Wextra -shared -Wl,--kill-at
            ${CMAKE_CURRENT_SOURCE_DIR}/wine-client/winusb_shim.c
            -o ${CMAKE_CURRENT_BINARY_DIR}/winusb_longene32.dll
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/wine-client/winusb_shim.c
    COMMENT "Building 32-bit WinUSB Wine shim DLL (winusb_longene32.dll)"
  )
  add_custom_command(
    OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/hid_longene32.dll
    COMMAND ${LONGENE_MINGW32_GCC} -O2 -Wall -Wextra -shared -Wl,--kill-at
            ${CMAKE_CURRENT_SOURCE_DIR}/wine-client/hid_shim.c
            -o ${CMAKE_CURRENT_BINARY_DIR}/hid_longene32.dll
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/wine-client/hid_shim.c
    COMMENT "Building 32-bit HID Wine shim DLL (hid_longene32.dll)"
  )
  add_custom_command(
    OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/setupapi_longene32.dll
    COMMAND ${LONGENE_MINGW32_GCC} -O2 -Wall -Wextra -shared -Wl,--kill-at
            ${CMAKE_CURRENT_SOURCE_DIR}/wine-client/setupapi_shim.c
            -o ${CMAKE_CURRENT_BINARY_DIR}/setupapi_longene32.dll -lws2_32
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/wine-client/setupapi_shim.c
    COMMENT "Building 32-bit SetupAPI Wine shim DLL (setupapi_longene32.dll)"
  )
  add_custom_command(
    OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/winscard_longene32.dll
    COMMAND ${LONGENE_MINGW32_GCC} -O2 -Wall -Wextra -shared -Wl,--kill-at
            ${CMAKE_CURRENT_SOURCE_DIR}/wine-client/winscard_shim.c
            -o ${CMAKE_CURRENT_BINARY_DIR}/winscard_longene32.dll -lws2_32
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/wine-client/winscard_shim.c
    COMMENT "Building 32-bit WinSCard Wine shim DLL (winscard_longene32.dll)"
  )
  add_custom_target(longene_wine_shim32 ALL
    DEPENDS ${CMAKE_CURRENT_BINARY_DIR}/longene_wine32.dll
            ${CMAKE_CURRENT_BINARY_DIR}/longene_launcher32.exe
            ${CMAKE_CURRENT_BINARY_DIR}/winusb_longene32.dll
            ${CMAKE_CURRENT_BINARY_DIR}/hid_longene32.dll
            ${CMAKE_CURRENT_BINARY_DIR}/setupapi_longene32.dll
            ${CMAKE_CURRENT_BINARY_DIR}/winscard_longene32.dll
  )
endif()

if(LONGENE_BUILD_TESTS)
  enable_testing()
  add_executable(longene-tests tests/test_classify.cpp tests/test_pe.cpp tests/test_irp.cpp tests/test_kernel.cpp tests/test_memory.cpp tests/test_inf.cpp tests/test_loader.cpp tests/test_broker.cpp tests/test_urb.cpp tests/test_sandbox_kmdf.cpp tests/test_ipc.cpp tests/test_wine_client.cpp wine-client/device_client.c tests/test_fuzz.cpp tests/test_tiers.cpp tests/test_vfio.cpp tests/test_compat.cpp tests/test_software_dongle.cpp tests/test_installer.cpp tests/test_extract.cpp tests/test_service_shim.cpp tests/test_daemon.cpp tests/test_supervisor.cpp tests/test_host_ipc.cpp tests/test_dispatch.cpp tests/test_serial.cpp tests/test_packaging.cpp tests/test_vm.cpp tests/test_gui.cpp tests/test_wine_installer.cpp tests/test_plugwine_features.cpp tests/test_v41_gaps.cpp tests/test_v42_crossover_gaps.cpp tests/test_subsystems.cpp)
  target_link_libraries(longene-tests PRIVATE longene_common)
  target_compile_definitions(longene-tests PRIVATE LONGENE_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
  # Tests use assert() with side effects; keep them live in release builds.
  target_compile_options(longene-tests PRIVATE -UNDEBUG)
  add_test(NAME longene-tests COMMAND longene-tests)
endif()

install(TARGETS longenectl longened longene-host RUNTIME DESTINATION bin)
install(PROGRAMS packaging/plugwine DESTINATION bin)
install(FILES
        ${CMAKE_CURRENT_BINARY_DIR}/longene_wine.dll
        ${CMAKE_CURRENT_BINARY_DIR}/longene_launcher.exe
        ${CMAKE_CURRENT_BINARY_DIR}/winusb_longene.dll
        ${CMAKE_CURRENT_BINARY_DIR}/hid_longene.dll
        ${CMAKE_CURRENT_BINARY_DIR}/setupapi_longene.dll
        ${CMAKE_CURRENT_BINARY_DIR}/winscard_longene.dll
        ${CMAKE_CURRENT_BINARY_DIR}/longene_wine32.dll
        ${CMAKE_CURRENT_BINARY_DIR}/longene_launcher32.exe
        ${CMAKE_CURRENT_BINARY_DIR}/winusb_longene32.dll
        ${CMAKE_CURRENT_BINARY_DIR}/hid_longene32.dll
        ${CMAKE_CURRENT_BINARY_DIR}/setupapi_longene32.dll
        ${CMAKE_CURRENT_BINARY_DIR}/winscard_longene32.dll
        DESTINATION bin OPTIONAL)
install(FILES README.md LICENSES.md COPYING.LGPL-2.1 COPYING.GPL-2.0
        DESTINATION share/doc/longene-ng)
install(DIRECTORY docs/ DESTINATION share/doc/longene-ng/docs
        FILES_MATCHING PATTERN "*.md")
install(FILES packaging/longened.service
        DESTINATION lib/systemd/user)
install(FILES packaging/99-longene-ng.rules
        DESTINATION lib/udev/rules.d)
install(FILES packaging/plugwine.desktop packaging/longene-gui.desktop
        DESTINATION share/applications)
install(FILES packaging/plugwine.svg packaging/longene-ng.svg
        DESTINATION share/icons/hicolor/scalable/apps)
install(FILES packaging/plugwine.png
        DESTINATION share/icons/hicolor/256x256/apps)

# Beginner packages: `cmake --build build --target package` makes a
# .tar.gz everywhere and a .deb where dpkg is available.
set(CPACK_PACKAGE_NAME "plugwine")
set(CPACK_PACKAGE_VENDOR "PlugWine / Longene-ng contributors")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY
  "PlugWine (powered by Longene-ng) -- 1-click Windows hardware & dongle bridge for Linux")
set(CPACK_PACKAGE_HOMEPAGE_URL "https://github.com/testednation/longene-ng")
set(CPACK_RESOURCE_FILE_LICENSE "${CMAKE_CURRENT_SOURCE_DIR}/LICENSES.md")
set(CPACK_STRIP_FILES TRUE)
set(CPACK_GENERATOR "TGZ")
if(EXISTS "/usr/bin/dpkg-deb")
  list(APPEND CPACK_GENERATOR "DEB")
  set(CPACK_DEBIAN_PACKAGE_MAINTAINER "PlugWine / Longene-ng contributors")
  set(CPACK_DEBIAN_PACKAGE_SECTION "utils")
  set(CPACK_DEBIAN_PACKAGE_DEPENDS "libc6, libstdc++6, zlib1g")
endif()
include(CPack)
