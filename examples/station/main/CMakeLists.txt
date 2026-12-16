idf_component_register(SRCS station.c PRIV_REQUIRES esp_driver_usb_serial_jtag esp_driver_tsens esp_timer)
target_include_directories(${COMPONENT_LIB} PRIVATE "${CMAKE_CURRENT_LIST_DIR}/../../..")
target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror -Wvla -fno-strict-aliasing)
