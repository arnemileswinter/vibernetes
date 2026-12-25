# Lists, for every protobuf message, the numbers of the fields its Go
# marshaller writes only when they are set (pointers, slices, maps); it writes
# all others always.
#
#   cd kubernetes/staging/src
#   find k8s.io -name generated.pb.go | sort | xargs awk -f proto-optional.awk
#
# Output: `<message> <field number>...`, one line per message.

function hex(digits,    value, at) {
    value = 0
    for (at = 1; at <= length(digits); at++) {
        value = value * 16 + index("0123456789abcdef", substr(digits, at, 1)) - 1
    }
    return value
}

FNR == 1 {
    package = FILENAME
    sub(/\/generated\.pb\.go$/, "", package)
    gsub(/\//, ".", package)
    gsub(/-/, "_", package)
}
/^func \(m \*?[A-Za-z0-9_]+\) MarshalToSizedBuffer/ {
    name = $3
    sub(/\)$/, "", name)
    sub(/^\*/, "", name)
    line = package "." name
    next
}
line == "" {
    next
}
/^\tif (m\.[A-Za-z0-9_]+ != nil|len\(m\.[A-Za-z0-9_]+\) > 0) \{$/ {
    optional = 1
    next
}
# The key of a field is the last varint written before the block ends, most
# significant byte first.
optional && /^\t+dAtA\[i\] = 0x[0-9a-f]+$/ {
    byte = hex(substr($3, 3)) % 128
    key = continued ? key * 128 + byte : byte
    continued = 1
    next
}
optional && !/^\t+i--$/ {
    continued = 0
}
optional && /^\t}$/ {
    line = line " " int(key / 8)
    optional = 0
}
/^}/ {
    print line
    line = ""
}
