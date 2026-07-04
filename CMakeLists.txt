cmake_minimum_required(VERSION 3.21)
project(SentinelFirewall VERSION 5.0 LANGUAGES CXX C)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)

option(WITH_DPDK   "Enable DPDK for 100Gbps packet processing" OFF)
option(WITH_ONNX   "Enable ONNX Runtime for ML inference"      ON)
option(WITH_LIBOQS "Enable post-quantum crypto (liboqs)"       ON)

add_compile_options(
  -O2 -pipe -fstack-protector-strong -fPIE
  -D_FORTIFY_SOURCE=2
  -Wformat -Wformat-security
  -Wall -Wextra
  -Wno-unused-parameter
  -Wno-unused-variable
  -Wno-deprecated-declarations
)
add_link_options(-pie -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack)

find_package(Qt6 REQUIRED COMPONENTS Core Network NetworkAuth Sql Concurrent Widgets)
find_package(OpenSSL REQUIRED)
find_library(LIBBPF_LIB bpf REQUIRED)
find_path(LIBBPF_INCLUDE bpf/libbpf.h REQUIRED)

find_package(PkgConfig REQUIRED)
pkg_check_modules(CAPSTONE capstone)
pkg_check_modules(UNICORN unicorn)
if(CAPSTONE_FOUND)
  add_compile_definitions(HAS_CAPSTONE=1)
  message(STATUS "Capstone found - IDAEngine disassembly enabled")
else()
  message(STATUS "Capstone NOT found - IDAEngine will run in LIEF-only mode (install libcapstone-dev)")
endif()
if(UNICORN_FOUND)
  add_compile_definitions(HAS_UNICORN=1)
  message(STATUS "Unicorn found - IDAEngine emulation enabled")
else()
  message(STATUS "Unicorn NOT found - IDAEngine emulation disabled (install libunicorn-dev)")
endif()

if(WITH_ONNX)
  find_path(ONNX_INCLUDE onnxruntime_cxx_api.h HINTS /usr/local/include/onnxruntime /usr/include/onnxruntime)
  find_library(ONNX_LIB onnxruntime HINTS /usr/local/lib /usr/lib)
  if(ONNX_INCLUDE AND ONNX_LIB)
    add_compile_definitions(HAS_ONNX=1)
    message(STATUS "ONNX Runtime found - encrypted traffic ML enabled")
  else()
    message(STATUS "ONNX Runtime not found - heuristic ETA fallback")
    set(WITH_ONNX OFF)
  endif()
endif()

if(WITH_DPDK)
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(DPDK REQUIRED libdpdk)
  add_compile_definitions(WITH_DPDK=1)
endif()

if(WITH_LIBOQS)
  find_library(LIBOQS_LIB oqs HINTS /usr/local/lib)
  find_path(LIBOQS_INCLUDE oqs/oqs.h HINTS /usr/local/include)
  if(LIBOQS_LIB AND LIBOQS_INCLUDE)
    add_compile_definitions(HAS_LIBOQS=1)
  else()
    set(WITH_LIBOQS OFF)
  endif()
endif()

option(WITH_EBPF "Compile the eBPF/XDP kernel program (needs clang + kernel headers)" ON)

find_program(CLANG clang)
if(WITH_EBPF AND CLANG)
  add_custom_command(
    OUTPUT ${CMAKE_BINARY_DIR}/xdp_firewall.o
    COMMAND ${CLANG} -O2 -target bpf -I/usr/include -I/usr/include/x86_64-linux-gnu
        -c ${CMAKE_SOURCE_DIR}/ebpf/xdp_firewall.c
        -o ${CMAKE_BINARY_DIR}/xdp_firewall.o
    DEPENDS ${CMAKE_SOURCE_DIR}/ebpf/xdp_firewall.c
    COMMENT "Compiling eBPF/XDP kernel program"
  )
  add_custom_target(ebpf_prog ALL DEPENDS ${CMAKE_BINARY_DIR}/xdp_firewall.o)
  message(STATUS "eBPF/XDP program will be compiled (disable with -DWITH_EBPF=OFF)")
else()
  # eBPF disabled (either WITH_EBPF=OFF or clang missing). EBPFLoader
  # degrades gracefully at runtime: XDP acceleration is off, but the
  # normal packet path and the entire detection pipeline work fine.
  add_custom_target(ebpf_prog ALL COMMAND ${CMAKE_COMMAND} -E echo
    "eBPF/XDP disabled - XDP acceleration off (detection pipeline unaffected)")
  if(NOT CLANG)
    message(STATUS "clang NOT found - eBPF/XDP disabled")
  else()
    message(STATUS "eBPF/XDP disabled via -DWITH_EBPF=OFF")
  endif()
endif()

set(SOURCES
  src/main.cpp
  src/FirewallEngine.cpp
  src/RuleEngine.cpp
  src/IDSEngine.cpp
  src/SSLInspector.cpp
  src/EBPFLoader.cpp
  src/VPNTorDetector.cpp
  src/UEBAEngine.cpp
  src/EDREngine.cpp
  src/AttackTechniqueEngine.cpp
  src/DLPEngine.cpp
  src/AntiVirus.cpp
  src/GeoBlocker.cpp
  src/ReconDetectionEngine.cpp
  src/ReconAIAgent.cpp
  src/LicenseManager.cpp
  src/DeviceMonitor.cpp
  src/NACController.cpp
  src/SIEMConnector.cpp
  src/SOAREngine.cpp
  src/XDREngine.cpp
  src/HAController.cpp
  src/FleetConnector.cpp
  src/SecretStore.cpp
  src/AlertManager.cpp
  src/PythonBridge.cpp
  src/DeviceScanner.cpp
  src/WindowsDeviceAgent.cpp
  src/VulnerabilityFeedEngine.cpp
  src/AIOrchestrator.cpp
  src/KnowledgeBase.cpp
  src/APIServer.cpp
  src/JA4Fingerprinter.cpp
  src/SignatureUpdater.cpp
  src/RedTeamHunter.cpp
  src/EncryptedTrafficAnalyst.cpp
  src/DepartmentManager.cpp
  src/OllamaBridge.cpp
  src/PenTesterAgent.cpp
  src/DNSFirewall.cpp
  src/DeviceController.cpp
  src/HoneypotEngine.cpp
  src/SandboxDetonator.cpp
  src/ZTNABroker.cpp
  src/BeaconDetector.cpp
  src/ConnectionMonitor.cpp
  src/DeceptionEngine.cpp
  src/DeviceFingerprint.cpp
  src/CloudConnector.cpp
  src/MLTrainer.cpp
  src/AIPentestDefense.cpp
  src/PostExploitLogger.cpp
  src/CommanderAutoFix.cpp
  src/IDAEngine.cpp
  src/PolymorphicAnalyzer.cpp
  src/BehavioralSignatureEngine.cpp
  src/SegmentationPolicy.cpp
  src/AICodeContextAnalyzer.cpp
  src/OTProtocolParser.cpp
  src/MemoryForensics.cpp
  src/ForensicTimeline.cpp
  src/YARARuleManager.cpp
  src/SigmaHunter.cpp
  src/D3FENDMapper.cpp
  src/DecompilerEngine.cpp
  src/InlineAnalysisBroker.cpp
  src/DarkwebMonitor.cpp
  src/WAFEngine.cpp
  src/ContainerSecurity.cpp
  src/EmailDLP.cpp
  src/HealthMonitor.cpp
  src/CheckpointEngine.cpp
  src/AutoIsolation.cpp
  src/DownloadInspector.cpp
  src/ICAPServer.cpp
)

add_executable(sentinel ${SOURCES})
add_dependencies(sentinel ebpf_prog)

target_include_directories(sentinel PRIVATE
  ${CMAKE_SOURCE_DIR} ${CMAKE_SOURCE_DIR}/src
  ${LIBBPF_INCLUDE} ${OPENSSL_INCLUDE_DIR}
)

target_link_libraries(sentinel PRIVATE
  Qt6::Core
  Qt6::Network
  Qt6::NetworkAuth
  Qt6::Sql
  Qt6::Concurrent
  ${LIBBPF_LIB}
  ${OPENSSL_LIBRARIES}
  pthread
)

if(CAPSTONE_FOUND)
  target_include_directories(sentinel PRIVATE ${CAPSTONE_INCLUDE_DIRS})
  target_link_libraries(sentinel PRIVATE ${CAPSTONE_LIBRARIES})
endif()
if(UNICORN_FOUND)
  target_include_directories(sentinel PRIVATE ${UNICORN_INCLUDE_DIRS})
  target_link_libraries(sentinel PRIVATE ${UNICORN_LIBRARIES})
endif()

if(WITH_ONNX AND ONNX_LIB)
  target_include_directories(sentinel PRIVATE ${ONNX_INCLUDE})
  target_link_libraries(sentinel PRIVATE ${ONNX_LIB})
endif()

if(WITH_DPDK)
  target_include_directories(sentinel PRIVATE ${DPDK_INCLUDE_DIRS})
  target_link_libraries(sentinel PRIVATE ${DPDK_LIBRARIES})
endif()

if(WITH_LIBOQS AND LIBOQS_LIB)
  target_include_directories(sentinel PRIVATE ${LIBOQS_INCLUDE})
  target_link_libraries(sentinel PRIVATE ${LIBOQS_LIB})
endif()

install(TARGETS sentinel DESTINATION /usr/local/bin)
install(FILES ${CMAKE_BINARY_DIR}/xdp_firewall.o DESTINATION /usr/local/lib/sentinel OPTIONAL)

# ─────────────────────────────────────────────────────────────────────────
#  sentinel-gui — native Qt 6 Widgets desktop control panel.
#  Standalone window that talks to the running firewall over its REST API.
#  Built as a separate executable so the headless firewall does not depend
#  on Qt Widgets.
# ─────────────────────────────────────────────────────────────────────────
add_executable(sentinel-gui
  gui/SentinelGui.cpp
  gui/SentinelGui.h
)
target_link_libraries(sentinel-gui PRIVATE
  Qt6::Core
  Qt6::Network
  Qt6::Widgets
)
install(TARGETS sentinel-gui DESTINATION /usr/local/bin)

# ─────────────────────────────────────────────────────────────────────────
#  sentinel-manager — central fleet manager (enterprise/ministry deployments).
#  Headless Qt/C++ service: appliances enroll + heartbeat in; operators drive
#  it via the embedded console / REST API. Separate executable so it can run on
#  a dedicated management host independent of the firewall appliance.
# ─────────────────────────────────────────────────────────────────────────
add_executable(sentinel-manager
  manager/main.cpp
  manager/FleetStore.cpp
  manager/FleetStore.h
  manager/ManagerServer.cpp
  manager/ManagerServer.h
)
target_link_libraries(sentinel-manager PRIVATE
  Qt6::Core
  Qt6::Network
)
install(TARGETS sentinel-manager DESTINATION /usr/local/bin)

