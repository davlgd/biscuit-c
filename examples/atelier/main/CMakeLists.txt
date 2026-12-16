idf_component_register(SRCS main.c EMBED_TXTFILES mobile.html
    PRIV_REQUIRES esp_driver_usb_serial_jtag esp_driver_tsens esp_driver_rmt esp_timer
                  esp_wifi esp_netif esp_http_server esp_http_client esp_event nvs_flash)
if(STATION_RGB)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE STATION_RGB=1)
endif()
target_include_directories(${COMPONENT_LIB} PRIVATE "${CMAKE_CURRENT_LIST_DIR}/../../.."
    "${CMAKE_CURRENT_LIST_DIR}/../../../build/atelier")
target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror -Wvla -fno-strict-aliasing)
