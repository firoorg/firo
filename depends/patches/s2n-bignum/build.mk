# Read after the upstream x86/ or arm/ Makefile, whose OBJ lists the library
# objects. Its rules call the build machine's `as` and `ar`, so these rules
# replace them with the host toolchain to allow cross-compiling.

%.o: %.S
	$(CC) $(CPPFLAGS) $(CFLAGS) -I../include -c -o $@ $<

libs2nbignum-host.a: $(OBJ)
	$(AR) rcs $@ $(OBJ)
