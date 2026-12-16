idf_component_register(SRCS probe.c PRIV_REQUIRES esp_wifi esp_netif esp_event esp_timer lwip esp_app_format esp_rom)
target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror -Wvla -fno-strict-aliasing)
