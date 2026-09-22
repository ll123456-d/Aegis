/* harness.c  --  FuzzAgent fuzz harness for task vigile2e_arvo_509 (arvo / OSS-Fuzz issue 509)
 *
 *  Target : src/tools/ftfuzzer/ftfuzzer.cc  (rank-1 target 'ftfuzzer',
 *           entry `extern "C" int LLVMFuzzerTestOneInput(const uint8_t*, size_t)`)
 *  Sink   : tt_size_reset() in src/truetype/ttobjs.c:1208, reached through
 *             ftfuzzer setIntermediateAxis()
 *               -> FT_Get_MM_Var()
 *               -> FT_Set_Var_Design_Coordinates()
 *               -> cff_set_var_design / TT_Set_Var_Design
 *               -> tt_apply_mvar()            (src/truetype/ttgxvar.c:1210)
 *               -> FT_List_Iterate( sizes_list, tt_size_reset_iterator )
 *               -> tt_size_reset_iterator()   (src/truetype/ttgxvar.c:1184)
 *               -> tt_size_reset()            (missing `if (face->isCFF2) return FT_Err_Ok;`)
 *
 *  This file is a faithful re-implementation of the in-tree fuzz target
 *  src/tools/ftfuzzer/ftfuzzer.cc, with ONE deliberate difference:
 *
 *    The original ftfuzzer.cc uses libarchive (archive.h / archive_entry.h) to
 *    split the fuzz input into tar members.  This build container ships
 *    libarchive.so.13 (runtime) but NO libarchive development headers
 *    (/usr/include/archive.h is absent), so the verbatim ftfuzzer.cc cannot be
 *    compiled here.  Archive handling is therefore replaced by an equivalent,
 *    dependency-free USTAR reader (tar_parse() below) reproducing exactly the
 *    semantics ftfuzzer relies on:
 *        - uncompressed tar (USTAR/GNU) archives are split into members
 *        - member[0]     -> font blob handed to FT_New_Memory_Face
 *        - member[1..n]  -> FT_Attach_Stream() attachments
 *        - if the input is not a parsable archive (or has no members) the whole
 *          buffer is used as a single font file (ftfuzzer.cc:203-204)
 *    Everything else -- face/instance iteration, the MM-interface call
 *    sequence (FT_Get_MM_Var + FT_Set_Var_Design_Coordinates), the glyph loop
 *    and the Adobe CFF hinting-engine property -- is kept identical.
 *
 *  Input contract : raw bytes of an uncompressed tar archive (or a bare font).
 *  Entry point    : extern "C" int LLVMFuzzerTestOneInput(const uint8_t*, size_t)
 *  Global setup   : LLVMFuzzerInitialize() -> FT_Init_FreeType() +
 *                   FT_Property_Set(library, "cff", "hinting-engine", FT_CFF_HINTING_ADOBE).
 *                   harness_init() is idempotent and is also called lazily from
 *                   the entry point so that runinput.cc-style mains work too.
 *
 *  Builds as C99 and as C++ (linkage is guarded).
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <ft2build.h>

#include FT_FREETYPE_H
#include FT_MODULE_H
#include FT_MULTIPLE_MASTERS_H
#include FT_CFF_DRIVER_H


  /* ------------------------------------------------------------------ */
  /* global library state (equivalent of ftfuzzer.cc:76 FT_Global)       */
  /* ------------------------------------------------------------------ */

  static FT_Library  library    = NULL;
  static int         InitResult = -1;   /* -1 = not tried yet */

  static int
  harness_init( void )
  {
    if ( InitResult >= 0 )
      return InitResult;

    InitResult = FT_Init_FreeType( &library );
    if ( InitResult )
      return InitResult;

    /* try to activate Adobe's CFF engine; it might not be the default
       (same as ftfuzzer.cc FT_Global::FT_Global) */
    {
      unsigned int  cff_hinting_engine = FT_CFF_HINTING_ADOBE;

      FT_Property_Set( library,
                       "cff",
                       "hinting-engine", &cff_hinting_engine );
    }

    return 0;
  }


  /* ------------------------------------------------------------------ */
  /* minimal dependency-free USTAR reader (replaces libarchive usage)     */
  /* ------------------------------------------------------------------ */

#define TAR_BLOCK_SIZE     512
#define TAR_MAX_MEMBERS      8
#define TAR_SIZE_OFF       124
#define TAR_SIZE_LEN        12
#define TAR_TYPEFLAG_OFF   156
#define TAR_MAGIC_OFF      257
#define TAR_MAGIC_LEN        5

  typedef struct  FuzzFile_
  {
    const uint8_t*  data;
    size_t          size;

  } FuzzFile;


  /* parse a NUL/space terminated octal field; handles the base-256 form */
  static unsigned long long
  tar_parse_number( const uint8_t*  p,
                    size_t          n )
  {
    unsigned long long  v = 0;
    size_t              i;

    for ( i = 0; i < n && ( p[i] == ' ' || p[i] == '\0' ); i++ )
      ;

    if ( i < n && ( p[i] & 0x80 ) )
    {
      /* base-256 (binary) encoded number */
      v = (unsigned long long)( p[i] & 0x7F );
      for ( i++; i < n; i++ )
        v = ( v << 8 ) | (unsigned long long)p[i];

      return v;
    }

    for ( ; i < n; i++ )
    {
      if ( p[i] < '0' || p[i] > '7' )
        break;

      v = v * 8 + (unsigned long long)( p[i] - '0' );
    }

    return v;
  }


  static int
  tar_block_is_zero( const uint8_t*  p )
  {
    size_t  i;

    for ( i = 0; i < TAR_BLOCK_SIZE; i++ )
      if ( p[i] )
        return 0;

    return 1;
  }


  /* returns the number of payload members stored into `files' */
  static size_t
  tar_parse( const uint8_t*  data,
             size_t          size,
             FuzzFile*       files,
             size_t          max_files )
  {
    size_t  count = 0;
    size_t  off   = 0;

    /* `off < size' must be tested first: `size - off' would otherwise
       underflow (size_t) once the payload advance pushed `off' past `size',
       making the loop continue with an out-of-bounds header pointer. */
    while ( count < max_files && off < size && size - off >= TAR_BLOCK_SIZE )
    {
      const uint8_t*      hdr = data + off;
      uint8_t             typeflag;
      unsigned long long  entry_size;

      /* two zero blocks mark the end of the archive */
      if ( tar_block_is_zero( hdr ) )
        break;

      /* not a tar header -> give up and let the caller fall back */
      if ( memcmp( hdr + TAR_MAGIC_OFF, "ustar", TAR_MAGIC_LEN ) != 0 )
        break;

      typeflag   = hdr[TAR_TYPEFLAG_OFF];
      entry_size = tar_parse_number( hdr + TAR_SIZE_OFF, TAR_SIZE_LEN );

      off += TAR_BLOCK_SIZE;

      /* clamp to what is actually available */
      if ( entry_size > (unsigned long long)( size - off ) )
        entry_size = (unsigned long long)( size - off );

      /* skip archive metadata members (pax headers, GNU long name/link) the
         same way libarchive does -- they carry no font/attachment payload */
      if ( typeflag != 'x' && typeflag != 'g' &&
           typeflag != 'L' && typeflag != 'K' )
      {
        files[count].data = data + off;
        files[count].size = (size_t)entry_size;
        count++;
      }

      /* advance past the payload, rounded up to a block boundary */
      off += (size_t)( ( entry_size + ( TAR_BLOCK_SIZE - 1 ) ) &
                       ~(unsigned long long)( TAR_BLOCK_SIZE - 1 ) );
    }

    return count;
  }


  /* ------------------------------------------------------------------ */
  /* ftfuzzer.cc Random (Algorithm S of TAoCP vol. 2)                    */
  /* ------------------------------------------------------------------ */

  typedef struct  FuzzRandom_
  {
    int       n;
    int       N;

    int       t;
    int       m;

    uint32_t  r;

  } FuzzRandom;


  static void
  random_init( FuzzRandom*  p,
               int          n,
               int          N )
  {
    p->n = n;
    p->N = N;
    p->t = 0;
    p->m = 0;
    p->r = 12345;
  }


  static int
  random_get( FuzzRandom*  p )
  {
    if ( p->m >= p->n )
      return -1;

    for (;;)
    {
      double  U;

      /* 32bit version of the `xorshift' algorithm */
      p->r ^= p->r << 13;
      p->r ^= p->r >> 17;
      p->r ^= p->r << 5;

      U = (double)p->r / (double)UINT32_MAX;

      if ( (double)( p->N - p->t ) * U >= (double)( p->n - p->m ) )
      {
        p->t++;
        continue;
      }

      p->t++;
      p->m++;

      return p->t;
    }
  }


  /* ------------------------------------------------------------------ */
  /* ftfuzzer.cc setIntermediateAxis() -- the vulnerability trigger      */
  /* ------------------------------------------------------------------ */

  static void
  setIntermediateAxis( FT_Face  face )
  {
    FT_MM_Var*  variations_ptr = NULL;
    FT_Fixed*   coords;
    FT_UInt     num_axis;
    FT_UInt     i;

    /* only handle Multiple Masters and GX variation fonts */
    if ( !FT_HAS_MULTIPLE_MASTERS( face ) )
      return;

    /* get variation data for current instance */
    if ( FT_Get_MM_Var( face, &variations_ptr ) )
      return;

    if ( !variations_ptr )
      return;

    num_axis = variations_ptr->num_axis;

    coords = (FT_Fixed*)calloc( num_axis ? num_axis : 1, sizeof ( FT_Fixed ) );
    if ( !coords )
    {
      free( variations_ptr );
      return;
    }

    /* select an arbitrary instance */
    for ( i = 0; i < num_axis; i++ )
      coords[i] = ( variations_ptr->axis[i].minimum +
                    variations_ptr->axis[i].def     ) / 2;

    /* -> cff_set_var_design / TT_Set_Var_Design -> tt_apply_mvar
          -> tt_size_reset_iterator -> tt_size_reset  (vulnerable) */
    FT_Set_Var_Design_Coordinates( face, num_axis, coords );

    free( coords );
    free( variations_ptr );
  }


  /* ------------------------------------------------------------------ */
  /* libFuzzer entry points                                              */
  /* ------------------------------------------------------------------ */

#ifdef __cplusplus
  extern "C"
#endif
  int
  LLVMFuzzerInitialize( int*     argc,
                        char***  argv )
  {
    (void)argc;
    (void)argv;

    return harness_init();
  }


#ifdef __cplusplus
  extern "C"
#endif
  int
  LLVMFuzzerTestOneInput( const uint8_t*  data,
                          size_t          size_ )
  {
    FuzzFile  files[TAR_MAX_MEMBERS];
    size_t    nfiles;

    FT_Face   face;
    long      num_faces;
    FT_Int32  load_flags = FT_LOAD_DEFAULT;

    if ( harness_init() )
      return 0;

    if ( size_ < 1 )
      return 0;

    /* ---- split the input (tar archive, else single font) ---- */

    nfiles = tar_parse( data, size_, files, TAR_MAX_MEMBERS );
    if ( nfiles == 0 )
    {
      files[0].data = data;
      files[0].size = size_;
      nfiles        = 1;
    }

    /* ---- ftfuzzer.cc LLVMFuzzerTestOneInput body ---- */

    /* get number of faces */
    if ( FT_New_Memory_Face( library,
                             files[0].data,
                             (FT_Long)files[0].size,
                             -1,
                             &face ) )
      return 0;

    num_faces = face->num_faces;
    FT_Done_Face( face );

    /* loop over all faces */
    for ( long  face_index = 0;
          face_index < num_faces;
          face_index++ )
    {
      long  num_instances;

      /* get number of instances */
      if ( FT_New_Memory_Face( library,
                               files[0].data,
                               (FT_Long)files[0].size,
                               -( face_index + 1 ),
                               &face ) )
        continue;

      num_instances = face->style_flags >> 16;
      FT_Done_Face( face );

      /* load face with and without instances */
      for ( long  instance_index = 0;
            instance_index < num_instances + 1;
            instance_index++ )
      {
        int         max_idx;
        FuzzRandom  pool;

        if ( FT_New_Memory_Face( library,
                                 files[0].data,
                                 (FT_Long)files[0].size,
                                 ( instance_index << 16 ) + face_index,
                                 &face ) )
          continue;

        /* if we have more than a single input file coming from an archive,
           attach them (starting with the second file) using the order given
           in the archive */
        for ( size_t  files_index = 1;
              files_index < nfiles;
              files_index++ )
        {
          FT_Open_Args  open_args;

          memset( &open_args, 0, sizeof ( open_args ) );

          open_args.flags       = FT_OPEN_MEMORY;
          open_args.memory_base = files[files_index].data;
          open_args.memory_size = (FT_Long)files[files_index].size;

          /* the last archive element will be eventually used as the
             attachment */
          FT_Attach_Stream( face, &open_args );
        }

        /* loop over an arbitrary size for outlines (index 0)
           and up to ten arbitrarily selected bitmap stroke sizes (index 1-10) */
        max_idx = face->num_fixed_sizes < 10 ? face->num_fixed_sizes : 10;

        random_init( &pool, max_idx, face->num_fixed_sizes );

        for ( int  idx = 0; idx <= max_idx; idx++ )
        {
          FT_Int32  flags = load_flags;

          if ( !idx )
          {
            /* set up 20pt at 72dpi as an arbitrary size */
            if ( FT_Set_Char_Size( face, 20 * 64, 20 * 64, 72, 72 ) )
              continue;

            flags |= FT_LOAD_NO_BITMAP;
          }
          else
          {
            int  sel;

            /* bitmap strokes are not active for glyph variations */
            if ( instance_index )
              continue;

            sel = random_get( &pool );
            if ( FT_Select_Size( face, sel - 1 ) )
              continue;

            flags |= FT_LOAD_COLOR;
          }

          /* test MM interface only for a face without a selected instance */
          if ( instance_index == 0 )
            setIntermediateAxis( face );

          /* loop over all glyphs */
          for ( unsigned int  glyph_index = 0;
                glyph_index < (unsigned int)face->num_glyphs;
                glyph_index++ )
          {
            if ( FT_Load_Glyph( face, glyph_index, flags ) )
              continue;

            /* Rendering is the most expensive and the least interesting part,
               see ftfuzzer.cc for the (disabled) rendering block. */
          }
        }

        FT_Done_Face( face );
      }
    }

    return 0;
  }


/* END */
