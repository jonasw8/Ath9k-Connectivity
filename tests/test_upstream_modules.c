#include "utils/includes.h"
#include "utils/common.h"
#include "utils/module_tests.h"
#include "crypto/crypto.h"
#include "utils/eloop.h"
int main(void){if(os_program_init()||eloop_init())return 2;int r=wpas_module_tests();eloop_destroy();os_program_deinit();return r<0;}
