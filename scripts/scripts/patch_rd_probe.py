#!/usr/bin/env python3
"""Patch UniXNURamDiskDxe.c: ConOut diagnostics + fall through to
PublishInitrd when the SEC entry-arg HOB / DTB is missing."""
import sys
import pathlib

p = pathlib.Path(sys.argv[1])
s = p.read_bytes().decode('utf-8')
if 'RD: entry' in s:
    sys.exit(0)

HELPERS = r'''
STATIC VOID ConP (CONST CHAR8 *S){CHAR16 W[240];UINTN i;for(i=0;S[i]&&i<239;i++)W[i]=(CHAR16)S[i];W[i]=0;if(gST&&gST->ConOut)gST->ConOut->OutputString(gST->ConOut,W);}
STATIC VOID ConH (CONST CHAR8 *L,UINT64 V){CHAR8 B[96];UINTN i,n;for(i=0;L[i]&&i<60;i++)B[i]=L[i];B[i++]='0';B[i++]='x';for(n=0;n<16;n++)B[i++]="0123456789abcdef"[(V>>(60-4*n))&15];B[i++]='\n';B[i]=0;ConP(B);}

'''

s = s.replace('STATIC\nVOID\nPublishInitrd (\n', HELPERS + 'STATIC\nVOID\nPublishInitrd (\n', 1)

MAIL = '  CONST UINT64 *Mailbox = (CONST UINT64 *)(UINTN)0xA70FF000ULL;\n'
DIAG = MAIL + r'''  ConP ("RD: publish\n");
  ConH ("RD: mb0=", Mailbox[0]);
  ConH ("RD: mb1=", Mailbox[1]);
  ConH ("RD: mb2=", Mailbox[2]);
  if ((Mailbox[1] != 0) && (Mailbox[1] < 0x100000000ULL) && ((Mailbox[1] & 7) == 0)) {
    ConH ("RD: mb1magic=", ReadUnaligned64 ((CONST UINT64 *)(UINTN)Mailbox[1]));
  }
'''
if MAIL not in s:
    sys.exit('no mailbox decl')
s = s.replace(MAIL, DIAG, 1)

OLD = '    Chosen = FdtPathOffset (Fdt, "/chosen");\n'
NEW = r'''    ConP ((Fdt == NULL) ? "RD: fdt null\n" : "RD: fdt ok\n");
    Chosen = (Fdt == NULL) ? -1 : FdtPathOffset (Fdt, "/chosen");
'''
if OLD not in s:
    sys.exit('no chosen line')
s = s.replace(OLD, NEW, 1)

A = '  Hob = GetFirstGuidHob (&mEntryArgHobGuid);'
B = '  PublishInitrd ((VOID *)(UINTN)Dtb);'
i = s.index(A)
j = s.index(B, i)
ENTRY = r'''  Hob = GetFirstGuidHob (&mEntryArgHobGuid);
  ConP ("RD: entry\n");
  ConH ("RD: hob=", (UINT64)(UINTN)Hob);
  Dtb = 0;
  if ((Hob != NULL) && (GET_GUID_HOB_DATA_SIZE (Hob) >= sizeof (UINT64))) {
    Dtb = ReadUnaligned64 ((CONST UINT64 *)GET_GUID_HOB_DATA (Hob));
    ConH ("RD: x0=", Dtb);
    if ((Dtb == 0) || ((Dtb & 3) != 0) || (FdtCheckHeader ((VOID *)(UINTN)Dtb) != 0)) {
      ConP ("RD: x0 not dtb\n");
      Dtb = 0;
    } else {
      ConH ("RD: dtbsz=", (UINT64)(UINT32)FdtTotalSize ((VOID *)(UINTN)Dtb));
    }
  } else {
    ConP ("RD: no hob\n");
  }

'''
s = s[:i] + ENTRY + s[j:]
if s.count('{') != s.count('}'):
    sys.exit('brace mismatch')
p.write_bytes(s.encode('utf-8'))
print('patched', p)
