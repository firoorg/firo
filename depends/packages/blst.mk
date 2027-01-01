package=blst
$(package)_version=a5fd18802be81996c80726573a88fff303d9940d
$(package)_download_path=https://github.com/dashpay/blst/archive
$(package)_download_file=$($(package)_version).tar.gz
$(package)_file_name=$(package)-$($(package)_download_file)
$(package)_sha256_hash=c85405a21a87d2648c26634bd6e6291b627fdf9a6f377dd885b1516db5a5f285

# As blst's build.sh does, without its probe of the build machine's CPU:
# server.c includes the other C sources and build/assembly.S the assembly for
# the target, which blst has for x86_64 and aarch64 only. __BLST_PORTABLE__
# picks the ADX code at run time.
$(package)_asm=$(filter x86_64 aarch64,$(host_arch))

define $(package)_set_vars
  $(package)_cppflags+=-D__BLST_PORTABLE__ $(if $($(package)_asm),,-D__BLST_NO_ASM__)
  $(package)_cflags+=-fno-builtin -fPIC
endef

define $(package)_build_cmds
  $($(package)_cc) $($(package)_cppflags) $($(package)_cflags) -c src/server.c -o server.o && \
  $(if $($(package)_asm),$($(package)_cc) $($(package)_cppflags) $($(package)_cflags) -c build/assembly.S -o assembly.o &&) \
  $($(package)_ar) rc libblst.a server.o $(if $($(package)_asm),assembly.o) && \
  $($(package)_ranlib) libblst.a
endef

define $(package)_stage_cmds
  mkdir -p $($(package)_staging_prefix_dir)/include $($(package)_staging_prefix_dir)/lib && \
  cp bindings/blst.h bindings/blst_aux.h $($(package)_staging_prefix_dir)/include/ && \
  cp libblst.a $($(package)_staging_prefix_dir)/lib/
endef
