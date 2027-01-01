package=mldsa
$(package)_version=2.1.0
$(package)_download_path=https://github.com/pq-code-package/mldsa-native/archive/refs/tags
$(package)_download_file=v$($(package)_version).tar.gz
$(package)_file_name=$(package)-$($(package)_version).tar.gz
$(package)_sha256_hash=6983c47f9df878dc327d09bf512ccbf092b8077f8dcde8c7c4c43935f5220a5f
$(package)_patches=mldsa_config.h
$(package)_build_subdir=mldsa

define $(package)_set_vars
  $(package)_cflags_linux=-fPIC
  $(package)_cflags_freebsd=-fPIC
endef

# The installed header includes mldsa_native_config.h from its own directory, so replacing the
# default configuration makes the library and the code that includes the header agree.
define $(package)_preprocess_cmds
  cp $($(package)_patch_dir)/mldsa_config.h mldsa/mldsa_native_config.h
endef

# mldsa_native.c #includes the rest of the C sources.
define $(package)_build_cmds
  $($(package)_cc) $($(package)_cppflags) $($(package)_cflags) -I. -c mldsa_native.c -o mldsa_native.o && \
  $($(package)_ar) rcs libmldsa65.a mldsa_native.o && \
  $($(package)_ranlib) libmldsa65.a
endef

define $(package)_stage_cmds
  mkdir -p $($(package)_staging_prefix_dir)/include/mldsa65 $($(package)_staging_prefix_dir)/lib && \
  cp mldsa_native.h mldsa_native_config.h $($(package)_staging_prefix_dir)/include/mldsa65/ && \
  cp libmldsa65.a $($(package)_staging_prefix_dir)/lib/
endef
