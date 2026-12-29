ENTRY(_E32Startup)
SECTIONS
{
 . = 0x8000;
 Image$$ER_RO$$Base = .;
 .text : { *(.text .text.* .emb_text .emb_text.*) }
 .imports : { *(.sgimport) }
 Image$$ER_RO$$Limit = .;
 .rodata : { *(.rodata .rodata.* .constdata .data.rel.ro*) }
 .init_array : {
   SHT$$INIT_ARRAY$$Base = .;
   KEEP(*(SORT(.init_array.*))) KEEP(*(.init_array))
   SHT$$INIT_ARRAY$$Limit = .;
 }
 .ARM.extab : { *(.ARM.extab* .gnu.linkonce.armextab.*) }
 .ARM.exidx : {
   .ARM.exidx$$Base = .;
   __exidx_start = .;
   *(.ARM.exidx* .gnu.linkonce.armexidx.*)
   __exidx_end = .;
   .ARM.exidx$$Limit = .;
 }
 . = ALIGN(4);
 __code_end = .;
 . = 0x400000;
 .data : { *(.data .data.*) }
 .bss : { *(.bss .bss.* COMMON) }
 /DISCARD/ : { *(.comment .note* .llvm_addrsig) }
}
