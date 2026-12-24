/* Disposicion de un .3dsx: codigo, rodata y datos+bss, cada uno alineado a 4 KB, desde la direccion 0. */
ENTRY(_start)
SECTIONS {
  . = 0;
  .text : { KEEP(*(.text.prm)) *(.text.start) *(.text .text.*) }
  . = ALIGN(0x1000);
  .rodata : { *(.rodata .rodata.*) }
  . = ALIGN(0x1000);
  .data : { *(.data .data.*) }
  .bss : { *(.bss .bss.*) *(COMMON) }
  /DISCARD/ : { *(.comment) *(.ARM.attributes) *(.note*) *(.ARM.exidx*) *(.ARM.extab*) *(.eh_frame*) }
}
