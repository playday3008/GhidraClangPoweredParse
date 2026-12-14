package playday3008.gcpp.processing;

import ghidra.program.model.data.*;
import ghidra.util.data.DataTypeParser;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.util.*;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

public class TypePool {
    private static final Logger LOGGER = LogManager.getLogger();
    private final DataTypeManager[] openArchives;

    // All maps are in declaration order, so resolution does not depend on hashing
    private final Map<String, ParsedType> parsedTypes = new LinkedHashMap<>();
    // Functions are never referred to by name as a type, so they must not collide with or
    // shadow one (struct stat vs stat()).
    private final Map<String, ParsedFunctionType> parsedFunctions = new LinkedHashMap<>();
    private final Map<String, ForwardDeclaration> forwardDeclarations = new LinkedHashMap<>();
    // Unnamed structs and unions: clang's spelling of the type -> name of the parsed type
    private final Map<String, String> inlineTypeNames = new HashMap<>();
    // Types declared in system headers, built on first use (see addFallbackType)
    private final Map<String, ParsedType> fallbackTypes = new LinkedHashMap<>();
    private final Map<String, DataType> builtFallbacks = new HashMap<>();
    private final Set<String> failedFallbacks = new HashSet<>();
    private final Set<String> fallbacksInProgress = new HashSet<>();
    // Fallback structs and unions that are only referenced so far, through their placeholder
    private final Set<String> pendingFallbacks = new LinkedHashSet<>();

    // Parsed types that have been built, by name
    private final Map<String, DataType> built = new HashMap<>();
    // Empty structs and unions standing in for records that are referenced before they are built
    // (or that cannot be built at all). Building the record fills its placeholder in place.
    private final Map<String, DataType> placeholders = new HashMap<>();
    // Placeholders whose record has not been built, so they must not be used by value
    private final Map<DataType, String> incomplete = new IdentityHashMap<>();
    // Parsed types given up on; their names no longer hide built-in or archive types
    private final Set<String> abandoned = new HashSet<>();

    // Lookup state: > 0 while resolving something that is only referenced (a pointer target or a
    // typedef's target) rather than used by value
    private int referenceDepth;
    // Parsed types that failed lookups had to wait for
    private final Set<String> waitingFor = new LinkedHashSet<>();
    // The parsed type whose dependencies are being looked up
    private String resolvingFor;

    private final StandAloneDataTypeManager dtm;
    private final DataTypeParser builtinParser;

    // Element type and trailing array dimensions, e.g. "int" and "[2][3]"; "[]" has no size
    private static final Pattern ARRAY_SUFFIX = Pattern.compile("^(.+?)((?:\\[\\d*])+)$");
    private static final Pattern ARRAY_DIMENSION = Pattern.compile("\\[(\\d*)]");
    // Qualifiers clang may spell after a '*'
    private static final Pattern POINTER_QUALIFIERS =
        Pattern.compile("(?:\\s*\\b(?:const|volatile|restrict|__restrict|__restrict__|__unaligned))+$");

    /**
     * @param openArchives additional DTMs to search for existing types (may be null)
     */
    public TypePool(DataTypeManager[] openArchives) {
        this.openArchives = openArchives;

        this.dtm = new StandAloneDataTypeManager(CategoryPath.ROOT.getName());
        // Only Ghidra's built-in types are looked up through the parser; everything else is
        // tracked explicitly, so two types with the same name in dtm cannot make a name
        // ambiguous. Pass null for DataTypeManagerService to avoid interactive chooser dialogs.
        this.builtinParser = new DataTypeParser(BuiltInDataTypeManager.getDataTypeManager(), this.dtm, null,
            DataTypeParser.AllowedDataTypes.FIXED_LENGTH);
    }

    public ResolutionResult resolve() {
        // Every type lookup may copy a type from an open archive into dtm, including the
        // unfulfilled-dependency report at the end, so the whole resolution needs the transaction.
        int transaction = this.dtm.startTransaction("Process clang types");
        try {
            return resolveInTransaction();
        } finally {
            this.dtm.endTransaction(transaction, true);
        }
    }

    private ResolutionResult resolveInTransaction() {
        LOGGER.debug("Starting type resolution for {} parsed types", parsedTypes.size());

        Set<ParsedType> outstandingParsedTypes = new LinkedHashSet<>(this.parsedTypes.values());
        outstandingParsedTypes.addAll(this.parsedFunctions.values());
        List<DataType> builtTypes = new ArrayList<>();
        List<ParsedType> unresolvedTypes = new ArrayList<>();

        // Build types as their dependencies become available. When nothing can be built any
        // more, give up on some of the remaining types (see giveUp) and try again, so that types
        // which only waited for those can fall back to built-in or archive types.
        int iteration = 0;
        while (!outstandingParsedTypes.isEmpty()) {
            boolean hasResolved = false;

            for (var it = outstandingParsedTypes.iterator(); it.hasNext(); ) {
                var parsedType = it.next();
                if (!this.checkDependenciesFulfilled(parsedType))
                    continue;
                it.remove();
                hasResolved = true;
                DataType dt = build(parsedType);
                if (dt != null) {
                    builtTypes.add(dt);
                } else {
                    abandon(parsedType);
                    unresolvedTypes.add(parsedType);
                }
            }

            iteration++;
            LOGGER.debug("Resolution pass {}: {} types remaining", iteration, outstandingParsedTypes.size());

            if (!hasResolved) {
                List<ParsedType> givenUp = giveUp(outstandingParsedTypes);
                outstandingParsedTypes.removeAll(givenUp);
                unresolvedTypes.addAll(givenUp);
            }
        }

        buildPendingFallbacks();

        Set<String> unresolvedDependencies = Set.of();
        if (!unresolvedTypes.isEmpty()) {
            // Names that were still emitted (say a typedef of a struct that could not be built,
            // which refers to its empty placeholder) are not reported as missing
            unresolvedDependencies = unresolvedTypes.stream()
                .flatMap(parsedType -> this.getUnfulfilledDependencies(parsedType).stream())
                .filter(dependency -> !built.containsKey(baseIdentifier(dependency)))
                .collect(Collectors.toCollection(LinkedHashSet::new));
            // A struct or union that could not be built but stays as an opaque placeholder is
            // reported by its own name, which matters when it only missed emitted names (cycles)
            for (ParsedType parsedType : unresolvedTypes) {
                String name = parsedType.getName();
                DataType placeholder = placeholders.get(name);
                if (placeholder != null && incomplete.containsKey(placeholder)
                        && unresolvedDependencies.stream().noneMatch(d -> baseIdentifier(d).equals(name)))
                    unresolvedDependencies.add(name);
            }
            LOGGER.warn("{} types could not be resolved due to unfulfilled dependencies: {}",
                unresolvedTypes.size(),
                unresolvedTypes.stream().map(ParsedType::getName).collect(Collectors.joining(", ")));
        }

        // Only the built types are returned. Whatever they reference (archive types, placeholders)
        // comes along when they are added to the destination; anything that lookups for types that
        // were given up on left in dtm does not.
        LOGGER.debug("Type resolution complete: {} types built in {} passes", builtTypes.size(), iteration);
        return new ResolutionResult(List.copyOf(builtTypes), Collections.unmodifiableSet(unresolvedDependencies));
    }

    private DataType build(ParsedType parsedType) {
        try {
            DataType dt = withContext(parsedType, () -> parsedType.createDataType(this));
            if (dt == null)
                return null;
            DataType resolved = this.dtm.addDataType(dt, DataTypeConflictHandler.REPLACE_HANDLER);
            if (!(parsedType instanceof ParsedFunctionType)) {
                built.put(parsedType.getName(), resolved);
                // The record replaced its placeholder in place, so the placeholder is complete now
                DataType placeholder = placeholders.get(parsedType.getName());
                if (placeholder != null)
                    incomplete.remove(placeholder);
            }
            return resolved;
        } catch (Exception e) {
            LOGGER.warn("Failed to create type '{}': {}", parsedType.getName(), e.getMessage());
            return null;
        }
    }

    /**
     * Gives up on a parsed type: its name falls back to built-in and archive types from now on.
     * If pointers already refer to its placeholder and such a type exists, the placeholder is
     * replaced by it everywhere; otherwise the placeholder stays, as an opaque type for pointers.
     */
    private void abandon(ParsedType parsedType) {
        if (parsedType instanceof ParsedFunctionType)
            return;
        String name = parsedType.getName();
        abandoned.add(name);
        DataType placeholder = placeholders.get(name);
        if (placeholder == null)
            return;
        DataType external = findExternal(name);
        if (external == null)
            return;
        try {
            DataType replacement = this.dtm.replaceDataType(placeholder, external, false);
            placeholders.remove(name);
            incomplete.remove(placeholder);
            LOGGER.debug("Replaced placeholder for '{}' with {}", name, replacement.getPathName());
        } catch (DataTypeDependencyException e) {
            LOGGER.warn("Could not replace placeholder for '{}': {}", name, e.getMessage());
        }
    }

    /**
     * Gives up on types when no outstanding type can be built, and returns them. Those missing a
     * dependency outright can never be built. If there are none, every remaining type waits for
     * another one; the ones in a cycle of waits can never be built either. Types that only waited
     * for a given-up type are checked again right away and given up on too if that leaves them
     * missing a dependency, rather than one more resolution pass per link of a chain.
     */
    private List<ParsedType> giveUp(Set<ParsedType> outstanding) {
        List<ParsedType> givenUp = new ArrayList<>();
        Map<ParsedType, Set<String>> waits = new LinkedHashMap<>();
        for (ParsedType pt : outstanding) {
            Set<String> waitsFor = waitsOf(pt);
            if (waitsFor == null)
                givenUp.add(pt);
            else
                waits.put(pt, waitsFor);
        }
        if (givenUp.isEmpty()) {
            givenUp.addAll(typesInCycles(waits));
            if (givenUp.isEmpty())
                givenUp.addAll(waits.keySet());
            waits.keySet().removeAll(givenUp);
        }

        Map<String, List<ParsedType>> waiters = new HashMap<>();
        for (var entry : waits.entrySet()) {
            for (String name : entry.getValue())
                waiters.computeIfAbsent(name, n -> new ArrayList<>()).add(entry.getKey());
        }
        Deque<ParsedType> work = new ArrayDeque<>(givenUp);
        for (ParsedType pt : givenUp)
            abandon(pt);
        while (!work.isEmpty()) {
            for (ParsedType waiter : waiters.getOrDefault(work.poll().getName(), List.of())) {
                if (!waits.containsKey(waiter) || waitsOf(waiter) != null)
                    continue;
                waits.remove(waiter);
                givenUp.add(waiter);
                abandon(waiter);
                work.add(waiter);
            }
        }
        return givenUp;
    }

    /**
     * The parsed types {@code type} still waits for, or null if a dependency is missing outright.
     * An empty set means it can be built now.
     */
    private Set<String> waitsOf(ParsedType type) {
        return withContext(type, () -> {
            Set<String> waitsFor = new LinkedHashSet<>();
            for (var dependency : type.getDependencies()) {
                waitingFor.clear();
                if (this.getType(dependency) == null) {
                    if (waitingFor.isEmpty())
                        return null;
                    waitsFor.addAll(waitingFor);
                }
            }
            return waitsFor;
        });
    }

    /**
     * The types that are part of a cycle in the wait graph: Tarjan's strongly connected
     * components, iteratively, since wait chains can be thousands of types long.
     */
    private List<ParsedType> typesInCycles(Map<ParsedType, Set<String>> waits) {
        Map<ParsedType, List<ParsedType>> edges = new LinkedHashMap<>();
        for (var entry : waits.entrySet()) {
            List<ParsedType> targets = new ArrayList<>();
            for (String name : entry.getValue()) {
                ParsedType target = parsedTypes.get(name);
                if (target != null && waits.containsKey(target))
                    targets.add(target);
            }
            edges.put(entry.getKey(), targets);
        }

        List<ParsedType> result = new ArrayList<>();
        Map<ParsedType, Integer> index = new HashMap<>();
        Map<ParsedType, Integer> lowLink = new HashMap<>();
        Deque<ParsedType> stack = new ArrayDeque<>();
        Set<ParsedType> onStack = new HashSet<>();
        // Explicit DFS stack of (vertex, position of the next edge to follow)
        Deque<Map.Entry<ParsedType, Integer>> dfs = new ArrayDeque<>();
        for (ParsedType start : edges.keySet()) {
            if (index.containsKey(start))
                continue;
            dfs.push(new AbstractMap.SimpleEntry<>(start, 0));
            index.put(start, index.size());
            lowLink.put(start, index.get(start));
            stack.push(start);
            onStack.add(start);
            while (!dfs.isEmpty()) {
                var frame = dfs.peek();
                ParsedType v = frame.getKey();
                List<ParsedType> out = edges.get(v);
                if (frame.getValue() < out.size()) {
                    ParsedType w = out.get(frame.getValue());
                    frame.setValue(frame.getValue() + 1);
                    if (!index.containsKey(w)) {
                        index.put(w, index.size());
                        lowLink.put(w, index.get(w));
                        stack.push(w);
                        onStack.add(w);
                        dfs.push(new AbstractMap.SimpleEntry<>(w, 0));
                    } else if (onStack.contains(w)) {
                        lowLink.put(v, Math.min(lowLink.get(v), index.get(w)));
                    }
                    continue;
                }
                dfs.pop();
                if (!dfs.isEmpty()) {
                    ParsedType parent = dfs.peek().getKey();
                    lowLink.put(parent, Math.min(lowLink.get(parent), lowLink.get(v)));
                }
                if (lowLink.get(v).equals(index.get(v))) {
                    List<ParsedType> component = new ArrayList<>();
                    ParsedType w;
                    do {
                        w = stack.pop();
                        onStack.remove(w);
                        component.add(w);
                    } while (w != v);
                    if (component.size() > 1 || out.contains(v)) {
                        Collections.reverse(component);
                        result.addAll(component);
                    }
                }
            }
        }
        return result;
    }

    public void addParsedType(ParsedType type) {
        if (type instanceof ParsedFunctionType function) {
            this.parsedFunctions.put(type.getName(), function);
            return;
        }
        // `typedef struct foo foo;` names the record a second time. Registering it would replace
        // the record, and the typedef can only ever resolve to itself.
        if (type instanceof ParsedTypedef typedef && type.getName().equals(baseName(typedef.getTypeName())))
            return;
        this.parsedTypes.put(type.getName(), type);
    }

    /**
     * Registers an unnamed struct or union, which clang spells by its location
     * ("struct (unnamed at foo.h:3:5)"), as a parsed type that this spelling resolves to.
     */
    public void addInlineType(String spelling, ParsedType type, boolean fallback) {
        this.inlineTypeNames.put(baseName(spelling), type.getName());
        if (fallback)
            addFallbackType(type);
        else
            addParsedType(type);
    }

    /**
     * Records a type declared in a system header. It is used only when no parsed, built-in or
     * archive type has its name, and is created only once something depends on it, so a big
     * system header contributes just the types that the parsed headers actually use. It is never
     * reported as unresolved itself.
     */
    public void addFallbackType(ParsedType type) {
        if (type instanceof ParsedFunctionType)
            return;
        if (type instanceof ParsedTypedef typedef && type.getName().equals(baseName(typedef.getTypeName())))
            return;
        this.fallbackTypes.putIfAbsent(type.getName(), type);
    }

    public boolean hasInlineType(String spelling) {
        return this.inlineTypeNames.containsKey(baseName(spelling));
    }

    /**
     * Records a struct or union that the headers declare without defining. It does not hide
     * built-in or archive types of the same name; pointers to it get an empty placeholder only
     * when nothing else provides the name.
     */
    public void addForwardDeclaration(String name, CategoryPath categoryPath, boolean isUnion) {
        this.forwardDeclarations.put(name, new ForwardDeclaration(categoryPath, isUnion));
    }

    public void clearParsedTypes() {
        this.parsedTypes.clear();
        this.parsedFunctions.clear();
        this.forwardDeclarations.clear();
        this.inlineTypeNames.clear();
        this.fallbackTypes.clear();
        this.builtFallbacks.clear();
        this.failedFallbacks.clear();
        this.pendingFallbacks.clear();
        this.built.clear();
        this.placeholders.clear();
        this.incomplete.clear();
        this.abandoned.clear();
    }

    public DataTypeManager getDataTypeManager() {
        return this.dtm;
    }

    /**
     * Closes the internal StandAloneDataTypeManager, releasing resources.
     * Call this when the TypePool is no longer needed.
     */
    public void close() {
        this.dtm.close();
    }

    /**
     * Resolves a type spelling as clang prints it ("const struct _FOO *", "DWORD[4]", ...), or
     * returns null if it is not available yet or not at all.
     */
    public DataType getType(String name) {
        // Clang may spell types as "const struct _FOO *" but we register them as "_FOO".
        // Ghidra data types don't model const/volatile.
        String spelling = baseName(name.trim()).trim();

        // Function pointers: no function type is built from the spelling, use a generic pointer
        if (spelling.contains("(*)") || spelling.contains("(^)"))
            return new PointerDataType(this.dtm);

        Matcher arrayMatcher = ARRAY_SUFFIX.matcher(spelling);
        if (arrayMatcher.matches()) {
            // Array elements are used by value, even inside a pointer or typedef target
            int savedDepth = referenceDepth;
            referenceDepth = 0;
            try {
                DataType dt = getType(arrayMatcher.group(1));
                if (dt == null)
                    return null;
                // T[2][3] is two arrays of T[3]: nest from the last dimension outwards. T[] (a
                // flexible array member, or a parameter, which FunctionDefinition turns into a
                // pointer) becomes a zero-length array.
                List<Integer> dimensions = new ArrayList<>();
                Matcher dimension = ARRAY_DIMENSION.matcher(arrayMatcher.group(2));
                while (dimension.find())
                    dimensions.add(dimension.group(1).isEmpty() ? 0 : Integer.parseInt(dimension.group(1)));
                for (int i = dimensions.size() - 1; i >= 0; i--)
                    dt = new ArrayDataType(dt, dimensions.get(i), dt.getLength(), this.dtm);
                return dt;
            } finally {
                referenceDepth = savedDepth;
            }
        }

        String unqualified = POINTER_QUALIFIERS.matcher(spelling).replaceFirst("");
        if (unqualified.endsWith("*")) {
            Set<String> outerWaits = new LinkedHashSet<>(waitingFor);
            waitingFor.clear();
            DataType target = getReferencedType(unqualified.substring(0, unqualified.length() - 1));
            boolean targetPending = !waitingFor.isEmpty();
            waitingFor.addAll(outerWaits);
            if (target != null)
                return new PointerDataType(target, this.dtm);
            // A parsed type that is not built yet: wait for it rather than settling for void *
            if (targetPending)
                return null;
            // Unknown target: a generic pointer
            return new PointerDataType(this.dtm);
        }

        DataType dt = resolveName(spelling);
        return referenceDepth > 0 || dt == null ? dt : requireComplete(dt);
    }

    /** Resolves a type that is only referenced, so a struct may still be an empty placeholder. */
    private DataType getReferencedType(String name) {
        referenceDepth++;
        try {
            return getType(name);
        } finally {
            referenceDepth--;
        }
    }

    /**
     * Returns {@code dt} if it can be used by value: not an unbuilt struct or union, not even
     * behind typedefs. Otherwise records the wait (unless the record was given up on) and
     * returns null.
     */
    private DataType requireComplete(DataType dt) {
        DataType base = dt;
        while (base instanceof TypeDef typedef)
            base = typedef.getDataType();
        String record = incomplete.get(base);
        if (record == null)
            return dt;
        if (parsedTypes.containsKey(record)) {
            if (!abandoned.contains(record))
                waitingFor.add(record);
            return null;
        }
        // A system-header struct that was only referenced so far: build it now, which fills the
        // placeholder in place. Anything else (a forward declaration) cannot be used by value.
        ParsedType fallback = fallbackTypes.get(record);
        if (fallback != null && !failedFallbacks.contains(record) && buildFallback(record, fallback) != null)
            return dt;
        return null;
    }

    /** Resolves a plain type name, without pointer or array suffixes. */
    private DataType resolveName(String spelledName) {
        String name = inlineTypeNames.getOrDefault(spelledName, spelledName);
        // A name defined by the parsed headers means that definition, not a built-in or archive
        // type of the same name (Ghidra 12.2 has built-in int8_t, uint32_t, ...). Until it is
        // built the dependency is unmet, except that a struct or union can be referenced through
        // its placeholder. If the parsed type turns out not to be buildable, resolve() abandons
        // it and the name falls through to built-in and archive types.
        ParsedType parsed = parsedTypes.get(name);
        if (parsed != null && !abandoned.contains(name)) {
            DataType own = built.get(name);
            if (own != null)
                return own;
            if (referenceDepth > 0 && isRecord(parsed))
                return placeholder(name, parsed.getCategoryPath(), parsed instanceof ParsedUnion);
            // A typedef that refers to its own name (`typedef struct PX *PX;`, where the tag lost
            // the name to the typedef) would wait for itself forever: its target is unknown
            if (name.equals(resolvingFor))
                return null;
            waitingFor.add(name);
            return null;
        }

        DataType external = findExternal(name);
        if (external != null)
            return external;

        DataType fallback = resolveFallback(name);
        if (fallback != null)
            return fallback;

        // A struct or union nothing else provides can still be referenced: an empty placeholder
        if (referenceDepth > 0) {
            if (parsed != null && isRecord(parsed))
                return placeholder(name, parsed.getCategoryPath(), parsed instanceof ParsedUnion);
            // Also a system-header struct that failed to build: pointers to it stay typed
            ParsedType fallbackRecord = fallbackTypes.get(name);
            if (fallbackRecord != null && isRecord(fallbackRecord))
                return placeholder(name, fallbackRecord.getCategoryPath(), fallbackRecord instanceof ParsedUnion);
            ForwardDeclaration forward = forwardDeclarations.get(name);
            if (forward != null)
                return placeholder(name, forward.categoryPath(), forward.isUnion());
        }
        return null;
    }

    /**
     * A type from a system header with this name, built now if needed. A struct or union that is
     * only referenced gets its placeholder, and is built after resolution (buildPendingFallbacks).
     */
    private DataType resolveFallback(String name) {
        DataType done = builtFallbacks.get(name);
        if (done != null)
            return done;
        ParsedType fallback = fallbackTypes.get(name);
        if (fallback == null || failedFallbacks.contains(name))
            return null;
        if (referenceDepth > 0 && isRecord(fallback)) {
            pendingFallbacks.add(name);
            return placeholder(name, fallback.getCategoryPath(), fallback instanceof ParsedUnion);
        }
        return buildFallback(name, fallback);
    }

    private DataType buildFallback(String name, ParsedType fallback) {
        if (!fallbacksInProgress.add(name))
            return null;
        Set<String> outerWaits = new LinkedHashSet<>(waitingFor);
        int outerDepth = referenceDepth;
        referenceDepth = 0;
        try {
            Set<String> waits = waitsOf(fallback);
            if (waits == null) {
                failedFallbacks.add(name);
                return null;
            }
            if (!waits.isEmpty()) {
                // Needs a parsed type that is not built yet: whoever asked waits for it too
                outerWaits.addAll(waits);
                return null;
            }
            DataType dt = withContext(fallback, () -> fallback.createDataType(this));
            if (dt == null) {
                failedFallbacks.add(name);
                return null;
            }
            DataType resolved = dtm.addDataType(dt, DataTypeConflictHandler.REPLACE_HANDLER);
            builtFallbacks.put(name, resolved);
            // A record replaced its placeholder in place
            DataType placeholder = placeholders.get(name);
            if (placeholder != null)
                incomplete.remove(placeholder);
            return resolved;
        } catch (Exception e) {
            LOGGER.warn("Failed to create type '{}': {}", name, e.getMessage());
            failedFallbacks.add(name);
            return null;
        } finally {
            referenceDepth = outerDepth;
            waitingFor.clear();
            waitingFor.addAll(outerWaits);
            fallbacksInProgress.remove(name);
        }
    }

    /**
     * Builds the system-header structs and unions that types only point to, filling their
     * placeholders. Building one can make more of them pending; those that cannot be built stay
     * empty placeholders.
     */
    private void buildPendingFallbacks() {
        while (!pendingFallbacks.isEmpty()) {
            String name = pendingFallbacks.iterator().next();
            pendingFallbacks.remove(name);
            if (!builtFallbacks.containsKey(name) && !failedFallbacks.contains(name))
                buildFallback(name, fallbackTypes.get(name));
        }
    }

    /** A built-in type, or a type from the open archives (copied into dtm), with this name. */
    private DataType findExternal(String name) {
        try {
            DataType dt = builtinParser.parse(name);
            if (dt != null)
                return dt;
        } catch (Exception ignored) {}

        if (openArchives != null) {
            for (DataTypeManager archive : openArchives) {
                DataType dt = findTypeByName(archive, name);
                if (dt != null)
                    return dtm.addDataType(dt, DataTypeConflictHandler.REPLACE_HANDLER);
            }
        }
        return null;
    }

    private DataType placeholder(String name, CategoryPath categoryPath, boolean isUnion) {
        return placeholders.computeIfAbsent(name, n -> {
            DataType empty = isUnion
                ? new UnionDataType(categoryPath, n, dtm)
                : new StructureDataType(categoryPath, n, 0, dtm);
            DataType resolved = dtm.addDataType(empty, DataTypeConflictHandler.REPLACE_HANDLER);
            incomplete.put(resolved, n);
            return resolved;
        });
    }

    private static boolean isRecord(ParsedType type) {
        return type instanceof ParsedStructure || type instanceof ParsedUnion || type instanceof ParsedVtable;
    }

    /**
     * Runs a dependency check or build of {@code type} in its lookup context: a typedef only
     * references its target, so the target may be a struct that is not built yet.
     */
    private <T> T withContext(ParsedType type, Supplier<T> action) {
        boolean reference = type instanceof ParsedTypedef;
        String outer = resolvingFor;
        resolvingFor = type.getName();
        if (reference)
            referenceDepth++;
        try {
            return action.get();
        } finally {
            if (reference)
                referenceDepth--;
            resolvingFor = outer;
        }
    }

    private static final String[] CV_QUALIFIERS = {"const ", "volatile ", "restrict ", "__unaligned "};
    private static final String[] ELABORATED_PREFIXES = {"struct ", "union ", "enum ", "class "};

    /**
     * Strips C/C++ CV qualifiers and elaborated type specifiers from a type name.
     * Handles "const struct _FOO *", "volatile DWORD", "const volatile int *", etc.
     * Ghidra data types don't model const/volatile, so these are safe to strip.
     * Returns the normalized name, or null if no changes were made.
     */
    private static String normalizeTypeName(String name) {
        String s = name;
        boolean changed = false;

        // Strip leading CV qualifiers (may be stacked: "const volatile struct _FOO")
        boolean stripped;
        do {
            stripped = false;
            for (String q : CV_QUALIFIERS) {
                if (s.startsWith(q)) {
                    s = s.substring(q.length());
                    changed = true;
                    stripped = true;
                    break;
                }
            }
        } while (stripped);

        // Strip elaborated type specifiers (struct/union/enum/class prefix)
        for (String p : ELABORATED_PREFIXES) {
            if (s.startsWith(p)) {
                s = s.substring(p.length());
                changed = true;
                break;
            }
        }

        return changed ? s : null;
    }

    /** The type name a spelling is built on: "const struct foo *[4]" -> "foo". */
    private static String baseIdentifier(String spelling) {
        String s = baseName(spelling.trim());
        int suffix = s.length();
        for (char c : new char[] { '*', '[', '(' }) {
            int i = s.indexOf(c);
            if (i >= 0)
                suffix = Math.min(suffix, i);
        }
        return s.substring(0, suffix).trim();
    }

    /** {@code name} without leading qualifiers and struct/union/enum/class keyword. */
    private static String baseName(String name) {
        String normalized = normalizeTypeName(name);
        return normalized != null ? normalized : name;
    }

    private DataType findTypeByName(DataTypeManager mgr, String name) {
        // Try direct lookup first (handles fully qualified names)
        List<DataType> results = new ArrayList<>();
        mgr.findDataTypes(name, results);
        if (!results.isEmpty())
            return results.get(0);
        return null;
    }

    private boolean hasType(String name) {
        return this.getType(name) != null;
    }

    private boolean checkDependenciesFulfilled(ParsedType type) {
        return withContext(type, () -> {
            for (var dependency : type.getDependencies()) {
                if (!this.hasType(dependency))
                    return false;
            }
            return true;
        });
    }

    private List<String> getUnfulfilledDependencies(ParsedType type) {
        return withContext(type, () -> type.getDependencies().stream().filter(s -> !this.hasType(s)).toList());
    }

    private record ForwardDeclaration(CategoryPath categoryPath, boolean isUnion) {}

    public static class ResolutionResult {
        private final List<DataType> dataTypes;
        private final Set<String> unresolvedDependencies;

        ResolutionResult(List<DataType> dataTypes, Set<String> unresolvedDependencies) {
            this.dataTypes = dataTypes;
            this.unresolvedDependencies = unresolvedDependencies;
        }

        public List<DataType> getDataTypes() {
            return this.dataTypes;
        }

        public Set<String> getUnresolvedDependencies() {
            return this.unresolvedDependencies;
        }
    }
}
