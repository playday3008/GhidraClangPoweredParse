package playday3008.gcpp.clang;

import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SegmentAllocator;

/**
 * Wrappers for the {@code java.lang.foreign} methods that were renamed when the API left preview.
 * <p>
 * This is the JDK 21 (preview API) variant, compiled for Ghidra releases whose
 * {@code application.java.compiler} is 21. The JDK 22+ variant lives in {@code src/ffm22}.
 */
final class Ffm {
    private Ffm() {}

    /** Reads a NUL-terminated UTF-8 string starting at offset 0 of {@code segment}. */
    static String getString(MemorySegment segment) {
        return segment.getUtf8String(0);
    }

    /** Allocates {@code value} as a NUL-terminated UTF-8 string. */
    static MemorySegment allocateString(SegmentAllocator allocator, String value) {
        return allocator.allocateUtf8String(value);
    }

    /** Allocates an array of {@code count} elements of {@code elementLayout}. */
    static MemorySegment allocateArray(SegmentAllocator allocator, MemoryLayout elementLayout, long count) {
        return allocator.allocateArray(elementLayout, count);
    }
}
