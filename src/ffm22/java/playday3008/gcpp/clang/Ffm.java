package playday3008.gcpp.clang;

import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SegmentAllocator;

/**
 * Wrappers for the {@code java.lang.foreign} methods that were renamed when the API left preview.
 * <p>
 * This is the JDK 22+ (final API) variant, compiled for Ghidra releases whose
 * {@code application.java.compiler} is 22 or newer. The JDK 21 variant lives in {@code src/ffm21}.
 */
final class Ffm {
    private Ffm() {}

    /** Reads a NUL-terminated UTF-8 string starting at offset 0 of {@code segment}. */
    static String getString(MemorySegment segment) {
        return segment.getString(0);
    }

    /** Allocates {@code value} as a NUL-terminated UTF-8 string. */
    static MemorySegment allocateString(SegmentAllocator allocator, String value) {
        return allocator.allocateFrom(value);
    }

    /** Allocates an array of {@code count} elements of {@code elementLayout}. */
    static MemorySegment allocateArray(SegmentAllocator allocator, MemoryLayout elementLayout, long count) {
        return allocator.allocate(elementLayout, count);
    }
}
