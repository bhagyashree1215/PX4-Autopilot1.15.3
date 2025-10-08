px4_add_library(tiny_aes
    aes.c
    aes.h
)

target_include_directories(tiny_aes
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}
)

target_compile_definitions(tiny_aes
    PRIVATE
        CTR=1
        CBC=0
        ECB=0
        AES128=1
        AES192=0
        AES256=0
)
