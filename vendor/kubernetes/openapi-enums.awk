# The enumerations in the OpenAPI definitions generated for the Go types, which the
# published documents leave out: one JSON object of definitions, their properties, and
# what each adds to the schema of the document. "description" is appended.
#
#   awk -f openapi-enums.awk pkg/generated/openapi/zz_generated.openapi.go \
#       staging/src/k8s.io/apiextensions-apiserver/pkg/generated/openapi/zz_generated.openapi.go

function unquote(line) {
    sub(/^[^"]*"/, "", line)
    sub(/"[^"]*$/, "", line)
    return line
}

FNR == 1 {
    delete package
    delete definition
}

/^\t[A-Za-z0-9]+ "k8s\.io\// {
    path = unquote($0)
    sub(/^k8s\.io/, "io.k8s", path)
    gsub(/\//, ".", path)
    package[$1] = path
}

/^\t\t[A-Za-z0-9]+\.[A-Za-z0-9]+\{\}\.OpenAPIModelName\(\): +schema_/ {
    split($1, type, /[.{]/)
    schema = $2
    sub(/\(.*/, "", schema)
    definition[schema] = package[type[1]] "." type[2]
}

/^func schema_/ {
    schema = $2
    sub(/\(.*/, "", schema)
    current = definition[schema]
}

/^\t\t\t\t\t"[^"]+": \{$/ {
    property = unquote($0)
    text = ""
    holder = ""
}

/^\t+Items: &spec\.SchemaOrArray/ { holder = "items" }
/^\t+AdditionalProperties: &spec\.SchemaOrBool/ { holder = "additionalProperties" }

/^\t\t\t\t\t\t\tDescription: / {
    text = unquote($0)
    at = match(text, /(\\n)*Possible enum values:/)
    text = at ? substr(text, at) : ""
}

# Both files define the types they share.
/^\t+Enum: / && !seen[current, property]++ {
    values = $0
    sub(/^[^{]*\{\}\{/, "[", values)
    sub(/\},$/, "]", values)
    added = "\"enum\": " values
    if (holder != "") {
        added = "\"" holder "\": {" added "}"
    }
    if (text != "") {
        added = added ", \"description\": \"" text "\""
    }
    if (current in found) {
        found[current] = found[current] ",\n    "
    } else {
        order[++count] = current
    }
    found[current] = found[current] "\"" property "\": {" added "}"
}

END {
    print "{"
    for (i = 1; i <= count; i++) {
        printf "  \"%s\": {\n    %s\n  }%s\n", order[i], found[order[i]], i < count ? "," : ""
    }
    print "}"
}
