import re


def _count_closing_braces_outside_strings(
    line: str,
    in_block_comment: bool = False,
) -> tuple[int, bool]:
    """Count closing braces outside strings and comments."""
    closing_braces = 0
    quote = None
    escaped = False
    index = 0

    while index < len(line):
        char = line[index]
        next_char = line[index + 1] if index + 1 < len(line) else ""

        if in_block_comment:
            if char == "*" and next_char == "/":
                in_block_comment = False
                index += 2
                continue
            index += 1
            continue

        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
        elif char in ("'", '"', "`"):
            quote = char
        elif char == "/" and next_char == "/":
            break
        elif char == "/" and next_char == "*":
            in_block_comment = True
            index += 2
            continue
        elif char == "}":
            closing_braces += 1

        index += 1

    return closing_braces, in_block_comment


class TaintState:
    """Track variables and properties that carry user-controlled data."""

    def __init__(self):
        self.variables = set()
        self.object_properties = set()

    def add(self, variable_name: str) -> None:
        self.variables.add(variable_name)

    def remove(self, variable_name: str) -> None:
        self.variables.discard(variable_name)

    def contains(self, variable_name: str) -> bool:
        return variable_name in self.variables

    def is_tainted(self, variable_name: str) -> bool:
        """Return whether a variable currently carries tainted data."""
        return variable_name in self.variables

    def propagate_from_expression(
        self,
        variable_name: str,
        expression: str,
        additional_tainted_variables=None,
    ) -> bool:
        """Propagate taint when an expression references a tainted variable."""
        tainted_variables = set(self.variables)

        if additional_tainted_variables:
            tainted_variables.update(additional_tainted_variables)


        for tainted_variable in tainted_variables:
            if re.search(
                rf"\b{re.escape(tainted_variable)}\b",
                expression,
            ):
                self.add(variable_name)
                return True

        return False

    def add_property(self, property_name: str) -> None:
        self.object_properties.add(property_name)

    def contains_property(self, property_name: str) -> bool:
        return property_name in self.object_properties
    def propagate_function_return(
        self,
        variable_name: str,
        function_name: str,
        arguments: list[str],
        function_definitions: dict,
    ) -> bool:
        """Propagate taint through a function return expression."""
        function_info = function_definitions.get(function_name)

        if not function_info:
            return False

        returned_parameter = function_info.get("returns_parameter")
        return_expression = function_info.get("return_expression")

        if not returned_parameter and not return_expression:
            return False

        parameters = function_info.get("parameters", [])

        if returned_parameter:
            try:
                parameter_index = parameters.index(returned_parameter)
            except ValueError:
                return False

            if parameter_index >= len(arguments):
                return False

            argument = arguments[parameter_index].strip()

            if self.is_tainted(argument):
                self.add(variable_name)
                return True

            return False

        if return_expression:
            tainted_parameters = set()

            for parameter_index, parameter in enumerate(parameters):
                if parameter_index >= len(arguments):
                    continue

                argument = arguments[parameter_index].strip()

                if not self.is_tainted(argument):
                    continue

                if re.search(
                    rf"\b{re.escape(parameter)}\b",
                    return_expression,
                ):
                    tainted_parameters.add(parameter)

            if not tainted_parameters:
                 return False

            # Handle returned objects such as:
            #
            # return {
            #     name: value
            # };
            #
            # If `value` is tainted, record `result.name`
            # as a tainted object property.
            object_return_match = re.search(
                r"\{\s*([A-Za-z_$][\w$]*)\s*:\s*"
                r"([A-Za-z_$][\w$]*)\s*\}",
                return_expression,
            )

            if object_return_match:
                property_name = object_return_match.group(1)
                property_value = object_return_match.group(2)

                if property_value in tainted_parameters:
                    self.add_property(
                        f"{variable_name}.{property_name}"
                    )
                    return True

            # Preserve existing behavior for normal returned
            # expressions such as `value.trim()` or `"url=" + value`.
            self.add(variable_name)
            return True

        return False

from backend.scanner.rules import (
    create_command_injection_finding,
    create_sql_injection_finding,
    create_xss_finding,
    create_prototype_pollution_finding,
    create_js_path_traversal_finding,
    create_js_ssrf_finding,
)


def _split_array_elements(array_contents: str) -> list[str]:
    """Split array elements on commas outside strings and nested brackets."""
    elements = []
    start = 0
    quote = None
    escaped = False
    nesting = 0

    for index, char in enumerate(array_contents):
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            continue

        if char in ("'", '"', "`"):
            quote = char
        elif char in "([{":
            nesting += 1
        elif char in ")]}":
            nesting -= 1
        elif char == "," and nesting == 0:
            elements.append(array_contents[start:index])
            start = index + 1

    elements.append(array_contents[start:])
    return elements


def _propagate_nested_object_destructuring(
    pattern: str,
    object_path: str,
    tainted_object_properties: set,
    user_controlled_variables: set,
) -> None:
    """Propagate taint through nested object destructuring patterns."""
    property_specs = _split_array_elements(pattern)
    excluded_properties = set()
    rest_binding = None

    # Identify properties excluded from the rest object.
    for spec in property_specs:
        spec = spec.strip()

        rest_match = re.fullmatch(
            r"\.\.\.\s*([A-Za-z_$][\w$]*)",
            spec,
        )

        if rest_match:
            rest_binding = rest_match.group(1)
            continue

        property_match = re.match(
            r"([A-Za-z_$][\w$]*)\s*(?::|=|$)",
            spec,
        )

        if property_match:
            excluded_properties.add(property_match.group(1))

    # Copy tainted properties that remain after exclusions.
    if rest_binding:
        source_prefix = f"{object_path}."

        for property_path in list(tainted_object_properties):
            if not property_path.startswith(source_prefix):
                continue

            remaining_path = property_path[len(source_prefix):]
            top_level_property = remaining_path.split(".", 1)[0]

            if top_level_property not in excluded_properties:
                tainted_object_properties.add(
                    f"{rest_binding}.{remaining_path}"
                )

    for property_spec in property_specs:
        property_spec = property_spec.strip()

        if not property_spec:
            continue

        property_match = re.fullmatch(
            r"([A-Za-z_$][\w$]*)\s*:\s*(.+)",
            property_spec,
            re.DOTALL,
        )

        if property_match:
            property_name = property_match.group(1)
            binding = property_match.group(2).strip()
        else:
            shorthand_match = re.fullmatch(
                r"([A-Za-z_$][\w$]*)(?:\s*=\s*.+)?",
                property_spec,
                re.DOTALL,
            )

            if not shorthand_match:
                continue

            property_name = shorthand_match.group(1)
            binding = property_spec

        full_property_path = f"{object_path}.{property_name}"

        nested_pattern_match = re.fullmatch(
            r"\{\s*(.*)\s*\}",
            binding,
            re.DOTALL,
        )

        if nested_pattern_match:
            _propagate_nested_object_destructuring(
                nested_pattern_match.group(1),
                full_property_path,
                tainted_object_properties,
                user_controlled_variables,
            )
            continue

        # Remove a default value from the destructured binding.
        binding = re.split(r"\s*=\s*", binding, maxsplit=1)[0].strip()

        if re.fullmatch(r"[A-Za-z_$][\w$]*", binding):
            if full_property_path in tainted_object_properties:
                user_controlled_variables.add(binding)


def analyze_javascript_file(file_path: str) -> list[dict]:
    """
    Analyze a JavaScript or TypeScript file for dangerous patterns.

    Returns:
        A list of security findings.
    """

    findings = []
    taint_state = TaintState()

    user_controlled_variables = taint_state.variables
    tainted_array_indices = set()
    array_alias_groups = {}
    known_array_names = set()
    tainted_object_properties = taint_state.object_properties

    def get_array_alias_group(array_name):
        return set(array_alias_groups.get(array_name, {array_name}))

    def detach_array_alias(array_name):
        previous_group = get_array_alias_group(array_name)
        remaining_group = previous_group - {array_name}

        for member in remaining_group:
            array_alias_groups[member] = remaining_group

        array_alias_groups[array_name] = {array_name}

    def link_array_alias(alias_name, original_name):
        alias_group = get_array_alias_group(alias_name)
        original_group = get_array_alias_group(original_name)
        merged_group = alias_group | original_group

        # Preserve tainted indices that existed before the alias was created.
        tainted_indices = {
            index
            for array_name, index in tainted_array_indices
            if array_name in merged_group
        }

        for member in merged_group:
            array_alias_groups[member] = merged_group

        # Share existing taint across all aliases.
        for member in merged_group:
            for index in tainted_indices:
                tainted_array_indices.add((member, index))

    def update_array_index_taint(array_name, index, is_tainted):
        for member in get_array_alias_group(array_name):
            index_reference = (member, index)

            if is_tainted:
                tainted_array_indices.add(index_reference)
            else:
                tainted_array_indices.discard(index_reference)

    tainted_function_parameters = {}
    prototype_pollution_keys = set()
    path_traversal_variables = set()
    ssrf_variables = set()

    try:
        with open(file_path, "r", encoding="utf-8-sig") as file:
            source_code = file.read()

    except OSError as error:
        return [
            {
                "type": "analysis_error",
                "file": file_path,
                "message": str(error),
            }
        ]

    lines = source_code.splitlines()

    # Track tainted values inside multiline nested object literals.
    nested_object_stack = []
    in_block_comment = False

    for object_line in lines:
        root_object_match = re.match(
            r"^\s*(?:const|let|var)\s+"
            r"([A-Za-z_$][\w$]*)\s*=\s*\{\s*$",
            object_line,
        )

        if root_object_match:
            nested_object_stack.append(
                (root_object_match.group(1), [])
            )
            continue

        nested_property_match = re.match(
            r"^\s*([A-Za-z_$][\w$]*)\s*:\s*\{\s*$",
            object_line,
        )

        if nested_property_match and nested_object_stack:
            root_name, property_path = nested_object_stack[-1]
            nested_object_stack.append(
                (
                    root_name,
                    property_path
                    + [nested_property_match.group(1)],
                )
            )
            continue

        leaf_property_match = re.match(
            r"^\s*([A-Za-z_$][\w$]*)\s*:\s*(.+?)\s*,?\s*$",
            object_line,
        )

        if leaf_property_match and nested_object_stack:
            property_name = leaf_property_match.group(1)
            property_value = leaf_property_match.group(2)

            if re.search(
                r"\b(?:request|req)\."
                r"(?:query|body|params)\b|"
                r"\bwindow\.location\b",
                property_value,
            ):
                root_name, property_path = nested_object_stack[-1]
                full_property_path = ".".join(
                    [root_name] + property_path + [property_name]
                )
                tainted_object_properties.add(full_property_path)
    # Preserve block-comment state between source lines.
    closing_braces, in_block_comment = (
        _count_closing_braces_outside_strings(
            object_line,
            in_block_comment,
        )
    )

    for _ in range(closing_braces):
        if nested_object_stack:
            nested_object_stack.pop()

    # Track simple function definitions and their parameter ranges.

    function_definitions = {}

    for index, line in enumerate(lines):

        function_match = re.search(
            r"\bfunction\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)",
            line,
        )

        if not function_match:
            continue

        function_name = function_match.group(1)

        parameters = [
            parameter.strip()
            for parameter in function_match.group(2).split(",")
            if parameter.strip()
        ]

        brace_depth = line.count("{") - line.count("}")
        end_line = index

        while brace_depth > 0 and end_line + 1 < len(lines):
            end_line += 1
            brace_depth += (
                lines[end_line].count("{")
                - lines[end_line].count("}")
            )

        returns_parameter = None
        return_expression = None

        for return_index in range(index, end_line + 1):
            function_line = lines[return_index]

            return_match = re.search(
                r"\breturn\s+(.+?)\s*;?\s*$",
                function_line,
            )

            if not return_match:
                continue

            expression = return_match.group(1).strip()

            # Support multiline returned objects such as:
            #
            # return {
            #     name: value
            # };
            #
            # Keep collecting lines until the object is closed.
            if expression.startswith("{") and "}" not in expression:
                return_lines = [expression]
                object_depth = (
                    expression.count("{") - expression.count("}")
                )

                next_index = return_index + 1

                while (
                    object_depth > 0
                    and next_index <= end_line
                ):
                    next_line = lines[next_index].strip()
                    return_lines.append(next_line)

                    object_depth += (
                        next_line.count("{")
                        - next_line.count("}")
                    )

                    next_index += 1

                expression = " ".join(return_lines).strip()

            return_expression = expression

            if expression in parameters:
                returns_parameter = expression

            break
        function_definitions[function_name] = {
            "parameters": parameters,
            "start": index,
            "end": end_line,
            "returns_parameter": returns_parameter,
            "return_expression": return_expression,
        }

    # Identify which function parameters receive user-controlled arguments.
    tainted_function_parameters = {}

    for function_name, function_info in function_definitions.items():
        parameters = function_info["parameters"]

        for line in lines:
            call_match = re.search(
                rf"\b{re.escape(function_name)}\s*\(([^)]*)\)",
                line,
            )

            if not call_match:
                continue

            arguments = [
                argument.strip()
                for argument in call_match.group(1).split(",")
            ]

            for index, argument in enumerate(arguments):
                if index >= len(parameters):
                    continue

                argument_is_tainted = False

                # Plain variable argument, for example:
                # render(input)
                if re.fullmatch(
                    r"[A-Za-z_$][\w$]*",
                    argument,
                ):
                    argument_is_tainted = taint_state.is_tainted(
                        argument
                    )

                    # Also check whether the argument is directly assigned
                    # from an obvious user-controlled source.
                    if not argument_is_tainted:
                        for source_line in lines:
                            if re.search(
                                rf"\b(?:const|let|var)\s+"
                                rf"{re.escape(argument)}\s*=\s*"
                                r"(?:request\.(?:query|body|params)\."
                                r"[A-Za-z_$][\w$]*|"
                                r"window\.location(?:\.[A-Za-z_$][\w$]*)?)",
                                source_line,
                            ):
                                argument_is_tainted = True
                                break

                # Object property argument, for example:
                # render(user.name)
                object_property_argument = re.fullmatch(
                    r"([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)",
                    argument,
                )

                if object_property_argument:
                    object_name = object_property_argument.group(1)
                    property_name = object_property_argument.group(2)

                    property_reference = (
                        f"{object_name}.{property_name}"
                    )

                    # Already-known tainted property.
                    if taint_state.contains_property(
                        property_reference
                    ):
                        argument_is_tainted = True

                    # Look for an object literal property such as:
                    #
                    # const user = {
                    #     name: input
                    # };
                    #
                    # and determine whether its value comes from a
                    # user-controlled source.
                    if not argument_is_tainted:
                        property_value = None

                        for object_index, object_line in enumerate(lines):
                            if re.search(
                                rf"\b(?:const|let|var)\s+"
                                rf"{re.escape(object_name)}\s*=\s*\{{",
                                object_line,
                            ):
                                for property_index in range(
                                    object_index + 1,
                                    len(lines),
                                ):
                                    property_line = lines[property_index]

                                    if re.search(
                                        r"\}",
                                        property_line,
                                    ):
                                        break

                                    property_match = re.search(
                                        rf"\b{re.escape(property_name)}"
                                        rf"\s*:\s*"
                                        rf"([A-Za-z_$][\w$]*)",
                                        property_line,
                                    )

                                    if property_match:
                                        property_value = (
                                            property_match.group(1)
                                        )
                                        break

                        if property_value:
                            # Property value is already tainted.
                            if taint_state.is_tainted(
                                property_value
                            ):
                                argument_is_tainted = True

                            # Or property value is directly assigned from
                            # a user-controlled request/location source.
                            if not argument_is_tainted:
                                for source_line in lines:
                                    if re.search(
                                        rf"\b(?:const|let|var)\s+"
                                        rf"{re.escape(property_value)}"
                                        rf"\s*=\s*"
                                        r"(?:request\."
                                        r"(?:query|body|params)\."
                                        r"[A-Za-z_$][\w$]*|"
                                        r"window\.location"
                                        r"(?:\.[A-Za-z_$][\w$]*)?)",
                                        source_line,
                                    ):
                                        argument_is_tainted = True
                                        break

                if argument_is_tainted:
                    tainted_function_parameters.setdefault(
                        function_name,
                        set(),
                    ).add(parameters[index])
    # Mark lines inside common brace-delimited control-flow blocks.
    # This conservative approximation avoids clearing taint when a
    # conditional safe overwrite might not execute.
    conditional_block_depths = []
    conditional_line_flags = [False] * len(lines)
    brace_depth = 0

    for source_index, source_line in enumerate(lines):
        while (
            conditional_block_depths
            and brace_depth < conditional_block_depths[-1]
        ):
            conditional_block_depths.pop()

        conditional_line_flags[source_index] = bool(
            conditional_block_depths
        )

        opening_braces = source_line.count("{")
        closing_braces = source_line.count("}")
        next_depth = brace_depth + opening_braces - closing_braces

        is_control_header = re.match(
            r"^\s*(?:}\s*)?(?:if\s*\(|else\b|switch\s*\(|"
            r"for\s*\(|while\s*\(|catch\s*\().*\{",
            source_line,
        )

        if is_control_header and next_depth > brace_depth:
            conditional_block_depths.append(next_depth)

        brace_depth = next_depth

    # Recognize only simple, adjacent if/else branches that both assign
    # quoted string literals to the same property. This is deliberately
    # not a general JavaScript parser.
    paired_safe_conditional_lines = set()
    identifier_pattern = r"[A-Za-z_$][\w$]*"
    safe_literal_pattern = r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')"""

    for branch_index in range(len(lines) - 4):
        if not re.match(
            r"^\s*if\s*\(.+\)\s*\{\s*$",
            lines[branch_index],
        ):
            continue
        if conditional_line_flags[branch_index]:
            continue

        first_assignment = re.match(
            rf"^\s*({identifier_pattern})\.({identifier_pattern})"
            rf"\s*=\s*({safe_literal_pattern})\s*;?\s*$",
            lines[branch_index + 1],
        )
        else_header = re.match(
            r"^\s*\}\s*else\s*\{\s*$",
            lines[branch_index + 2],
        )
        second_assignment = re.match(
            rf"^\s*({identifier_pattern})\.({identifier_pattern})"
            rf"\s*=\s*({safe_literal_pattern})\s*;?\s*$",
            lines[branch_index + 3],
        )
        closing_brace = re.match(
            r"^\s*\}\s*;?\s*$",
            lines[branch_index + 4],
        )

        if not all((
            first_assignment,
            else_header,
            second_assignment,
            closing_brace,
        )):
            continue

        first_property = first_assignment.group(1, 2)
        second_property = second_assignment.group(1, 2)

        if first_property == second_property:
            paired_safe_conditional_lines.update({
                branch_index + 1,
                branch_index + 3,
            })


    object_alias_groups = {}

    for line_number, line in enumerate(lines, start=1):
        # Propagate object-property taint through function mutations.
        # Process calls in source order so a safe overwrite clears taint.
        for function_name, function_info in function_definitions.items():
            current_index = line_number - 1

            # Do not interpret function declarations or body lines as calls.
            if (
                function_info["start"]
                <= current_index
                <= function_info["end"]
            ):
                continue

            for call_match in re.finditer(
                rf"\b{re.escape(function_name)}\s*\(([^)]*)\)",
                line,
            ):
                arguments = [
                    argument.strip()
                    for argument in call_match.group(1).split(",")
                ]
                parameters = function_info["parameters"]

                for body_index in range(
                    function_info["start"],
                    function_info["end"] + 1,
                ):
                    mutation_match = re.search(
                        r"\b([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)"
                        r"\s*=\s*(.+?)\s*;?\s*$",
                        lines[body_index],
                    )

                    if not mutation_match:
                        continue

                    object_parameter = mutation_match.group(1)
                    property_name = mutation_match.group(2)
                    assigned_expression = mutation_match.group(3).strip()

                    if object_parameter not in parameters:
                        continue

                    object_index = parameters.index(object_parameter)
                    if object_index >= len(arguments):
                        continue

                    object_argument = arguments[object_index]
                    if not re.fullmatch(
                        r"[A-Za-z_$][\w$]*",
                        object_argument,
                    ):
                        continue

                    value_is_tainted = bool(
                        re.search(
                            r"\b(?:request|req)\."
                            r"(?:query|body|params)\."
                            r"[A-Za-z_$][\w$]*",
                            assigned_expression,
                        )
                    ) or bool(
                        re.search(
                            r"\bwindow\.location\b",
                            assigned_expression,
                        )
                    )

                    if (
                        not value_is_tainted
                        and assigned_expression in parameters
                    ):
                        value_index = parameters.index(
                            assigned_expression
                        )

                        if value_index < len(arguments):
                            value_argument = arguments[value_index]

                            value_is_tainted = bool(
                                re.search(
                                    r"\b(?:request|req)\."
                                    r"(?:query|body|params)\."
                                    r"[A-Za-z_$][\w$]*",
                                    value_argument,
                                )
                            ) or bool(
                                re.search(
                                    r"\bwindow\.location\b",
                                    value_argument,
                                )
                            )

                            if re.fullmatch(
                                r"[A-Za-z_$][\w$]*",
                                value_argument,
                            ):
                                value_is_tainted = (
                                    value_is_tainted
                                    or value_argument
                                    in user_controlled_variables
                                )

                            if re.fullmatch(
                                r"[A-Za-z_$][\w$]*\."
                                r"[A-Za-z_$][\w$]*",
                                value_argument,
                            ):
                                value_is_tainted = (
                                    value_is_tainted
                                    or value_argument
                                    in tainted_object_properties
                                )
                    # Propagate taint when copying a property from
                    # another object passed to the function.
                    property_source_match = re.fullmatch(
                        r"([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)",
                        assigned_expression,
                    )

                    if property_source_match:
                        source_parameter = property_source_match.group(1)
                        source_property = property_source_match.group(2)

                        if source_parameter in parameters:
                            source_index = parameters.index(
                                source_parameter
                            )

                            if source_index < len(arguments):
                                source_argument = arguments[source_index]

                                if re.fullmatch(
                                    r"[A-Za-z_$][\w$]*",
                                    source_argument,
                                ):
                                    value_is_tainted = (
                                        value_is_tainted
                                        or (
                                            f"{source_argument}.{source_property}"
                                            in tainted_object_properties
                                        )
                                    )
                    property_reference = (
                        f"{object_argument}.{property_name}"
                    )

                    if value_is_tainted:
                        tainted_object_properties.add(property_reference)
                    else:
                        tainted_object_properties.discard(property_reference)

        effective_tainted_variables = set(user_controlled_variables)
        # Track user-controlled property keys.
        property_key_match = re.search(
            r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*"
            r"(?:request\.(?:query|body|params)|req\.(?:query|body|params))"
            r"\.[A-Za-z_$][\w$]*",
            line,
        )

        if property_key_match:
            prototype_pollution_keys.add(property_key_match.group(1))

        # Track user-controlled values used for filesystem paths.
        path_input_match = re.search(
            r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*"
            r"(?:request\.(?:query|body|params)|req\.(?:query|body|params))"
            r"\.[A-Za-z_$][\w$]*",
            line,
        )

        if path_input_match:
            path_traversal_variables.add(path_input_match.group(1))

        # Detect filesystem operations using user-controlled path values.
        path_traversal_match = re.search(
            r"\b(?:fs|fsp|fileSystem)\."
            r"(?:readFile|readFileSync|writeFile|writeFileSync|"
            r"appendFile|appendFileSync|open|openSync|unlink|unlinkSync|"
            r"mkdir|mkdirSync|readdir|readdirSync)\s*"
            r"\([^)]*\b([A-Za-z_$][\w$]*)\b[^)]*\)",
            line,
        )

        if (
            path_traversal_match
            and path_traversal_match.group(1)
            in path_traversal_variables
        ):
            findings.append(
                create_js_path_traversal_finding(
                    file_path,
                    line_number,
                    line.strip(),
                )
            )
        # Track user-controlled values used as request destinations.
        ssrf_input_match = re.search(
            r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*"
            r"(?:request\.(?:query|body|params)|req\.(?:query|body|params))"
            r"\.[A-Za-z_$][\w$]*",
            line,
        )

        if ssrf_input_match:
            ssrf_variables.add(ssrf_input_match.group(1))

        # Track URL objects created from SSRF-tainted values.
        # Example:
        # const target = request.query.url;
        # const url = new URL(target);
        url_constructor_match = re.search(
            r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*"
            r"new\s+URL\s*\(\s*([A-Za-z_$][\w$]*)\s*",
            line,
        )

        if (
            url_constructor_match
            and url_constructor_match.group(2) in ssrf_variables
        ):
            ssrf_variables.add(url_constructor_match.group(1))

        # Detect server-side HTTP requests using user-controlled destinations.
        ssrf_match = re.search(
            r"\b(?:fetch|axios\.(?:get|post|put|delete|request)|"
            r"http\.(?:get|request)|https\.(?:get|request))\s*"
            r"\([^)]*\b([A-Za-z_$][\w$]*)\b[^)]*\)",
            line,
        )

        # Include SSRF-tainted function parameters while analyzing
        # their corresponding function body.
        effective_ssrf_variables = set(ssrf_variables)

        for function_name, function_info in function_definitions.items():
            if (
                function_info["start"]
                < line_number - 1
                <= function_info["end"]
            ):
                effective_ssrf_variables.update(
                    tainted_function_parameters.get(
                        function_name,
                        set(),
                    )
                )

        if (
            ssrf_match
            and ssrf_match.group(1) in effective_ssrf_variables
        ):
            findings.append(
                create_js_ssrf_finding(
                    file_path,
                    line_number,
                    line.strip(),
                )
            )
        # Detect explicit dangerous prototype property writes.
        dangerous_prototype_match = re.search(
            r"\b[A-Za-z_$][\w$]*\s*\[\s*['\"]__proto__['\"]\s*\]\s*=",
            line,
        )

        if dangerous_prototype_match:
            findings.append(
                create_prototype_pollution_finding(
                    file_path,
                    line_number,
                    line.strip(),
                )
            )
        # Detect constructor.prototype pollution.
        constructor_prototype_match = re.search(
            r"\b[A-Za-z_$][\w$]*\s*\[\s*['\"]constructor['\"]\s*\]"
            r"\s*\[\s*['\"]prototype['\"]\s*\]\s*=",
            line,
        )
        if constructor_prototype_match:
            findings.append(
                create_prototype_pollution_finding(
                    file_path,
                    line_number,
                    line.strip(),
                )
            )
        # Detect dynamic property writes using user-controlled keys.
        dynamic_property_match = re.search(
            r"\b([A-Za-z_$][\w$]*)\s*\[\s*([A-Za-z_$][\w$]*)\s*\]\s*=",
            line,
        )

        if (
            dynamic_property_match
            and dynamic_property_match.group(2)
            in prototype_pollution_keys
        ):
            findings.append(
                create_prototype_pollution_finding(
                    file_path,
                    line_number,
                    line.strip(),
                )
            )
        # Track variables assigned from obvious user-controlled input.
        user_input_match = re.search(
            r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*"
            r"(?:request\.(?:query|body|params)\.[A-Za-z_$][\w$]*|"
            r"window\.location(?:\.[A-Za-z_$][\w$]*)?)",
            line,
        )
        array_source_match = re.search(
            r"^\s*(?:(?:const|let|var)\s+)?"
            r"([A-Za-z_$][\w$]*)\s*=\s*\[(.*)\]\s*;?\s*$",
            line,
        )

        if array_source_match:
            array_name = array_source_match.group(1)
            array_contents = array_source_match.group(2)
            detach_array_alias(array_name)
            known_array_names.add(array_name)
            array_alias_groups.setdefault(array_name, {array_name})

            for index, element in enumerate(
                _split_array_elements(array_contents)
            ):
                is_tainted = (
                    re.search(
                        r"(?:request\.(?:query|body|params)\.[A-Za-z_$][\w$]*|"
                        r"window\.location(?:\.[A-Za-z_$][\w$]*)?)",
                        element,
                    )
                    is not None
                    or any(
                        re.search(
                            rf"\b{re.escape(tainted_variable)}\b",
                            element,
                        )
                        for tainted_variable in user_controlled_variables
                    )
                )

                update_array_index_taint(
                    array_name,
                    index,
                    is_tainted,
                )
        # Track taint changes to numeric array index assignments.
        array_index_assignment_match = re.search(
            r"^\s*([A-Za-z_$][\w$]*)\s*\[\s*(\d+)\s*\]\s*=\s*(.+?)\s*;?\s*$",
            line,
        )

        if array_index_assignment_match:
            array_name = array_index_assignment_match.group(1)
            array_index = int(array_index_assignment_match.group(2))
            assigned_expression = array_index_assignment_match.group(3)

            if array_name in known_array_names:
                is_tainted = bool(
                    re.search(
                        r"(?:request\.(?:query|body|params)\.[A-Za-z_$][\w$]*|"
                        r"window\.location(?:\.[A-Za-z_$][\w$]*)?)",
                        assigned_expression,
                    )
                    or any(
                        re.search(
                            rf"\b{re.escape(tainted_variable)}\b",
                            assigned_expression,
                        )
                        for tainted_variable in user_controlled_variables
                    )
                )

                update_array_index_taint(
                    array_name,
                    array_index,
                    is_tainted,
                )

        if user_input_match:
            user_controlled_variables.add(user_input_match.group(1))

        # Track reassignment and update taint state.
        reassignment_match = re.search(
            r"^\s*([A-Za-z_$][\w$]*)\s*=\s*(.+)",
            line,
        )

        if reassignment_match:
            variable_name = reassignment_match.group(1)
            assigned_expression = reassignment_match.group(2)

            # User-controlled source -> tainted.
            if re.search(
                r"(?:request\.(?:query|body|params)\.[A-Za-z_$][\w$]*|"
                r"window\.location(?:\.[A-Za-z_$][\w$]*)?)",
                assigned_expression,
            ):
                user_controlled_variables.add(variable_name)

            # Derived from an already-tainted variable -> tainted.
            elif taint_state.propagate_from_expression(
                variable_name,
                assigned_expression,
                effective_tainted_variables,
            ):
                pass
            # Otherwise the previous taint is cleared.
            else:
                user_controlled_variables.discard(variable_name)

        # Propagate taint through array destructuring.
        array_destructuring_match = re.fullmatch(
            r"\s*(?:const|let|var)\s+"
            r"\[\s*(.*?)\s*\]\s*=\s*"
            r"([A-Za-z_$][\w$]*)\s*;?",
            line,
        )

        if array_destructuring_match:
            destructured_variables = array_destructuring_match.group(1)
            array_name = array_destructuring_match.group(2)

            for index, variable in enumerate(
                destructured_variables.split(",")
            ):
                variable = variable.strip()

                if not re.fullmatch(
                    r"[A-Za-z_$][\w$]*",
                    variable,
                ):
                    continue

                if any(
                    (member, index) in tainted_array_indices
                    for member in get_array_alias_group(array_name)
                ):
                    user_controlled_variables.add(variable)
        # Propagate taint through derived variables.
        derived_variable_match = re.search(
            r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(.+)",
            line,
        )

        if derived_variable_match:
            variable_name = derived_variable_match.group(1)
            assigned_expression = derived_variable_match.group(2)

            effective_tainted_variables = set(user_controlled_variables)
            array_index_match = re.fullmatch(
                r"\s*([A-Za-z_$][\w$]*)\s*\[\s*(\d+)\s*\]\s*;?",
                assigned_expression,
            )

            if array_index_match:
                array_name = array_index_match.group(1)
                array_index = int(array_index_match.group(2))

                if (array_name, array_index) in tainted_array_indices:
                    user_controlled_variables.add(variable_name)
                    effective_tainted_variables.add(variable_name)
            else:
                dynamic_array_index_match = re.fullmatch(
                    r"\s*([A-Za-z_$][\w$]*)\s*\[\s*[A-Za-z_$][\w$]*\s*\]\s*;?",
                    assigned_expression,
                )

                if dynamic_array_index_match:
                    array_name = dynamic_array_index_match.group(1)

                    if any(
                        tracked_array == array_name
                        for tracked_array, _ in tainted_array_indices
                    ):
                        user_controlled_variables.add(variable_name)
                        effective_tainted_variables.add(variable_name)
            # Propagate SSRF taint through derived variables.
            if any(
                re.search(
                    rf"\b{re.escape(ssrf_variable)}\b",
                    assigned_expression,
                )
                for ssrf_variable in ssrf_variables
            ):
                ssrf_variables.add(variable_name)
            # Include tainted function parameters inside their function body.
            for function_name, function_info in function_definitions.items():
                if (
                    function_info["start"]
                    < line_number - 1
                    <= function_info["end"]
                ):
                    effective_tainted_variables.update(
                        tainted_function_parameters.get(
                            function_name,
                            set(),
                        )
                    )
            # Handle a direct function call separately so that a tainted
            # argument does not automatically taint the return value.
            function_call_match = re.fullmatch(
                r"\s*([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*;?",
                assigned_expression,
            )

            if function_call_match:
                called_function = function_call_match.group(1)
                arguments = [
                    argument.strip()
                    for argument in function_call_match.group(2).split(",")
                    if argument.strip()
                ]

                function_info = function_definitions.get(called_function)

                if function_info:
                    taint_state.propagate_function_return(
                        variable_name,
                        called_function,
                        arguments,
                        function_definitions,
                    )

            else:
                # Non-function expressions can inherit taint from
                # already-tainted variables.
                taint_state.propagate_from_expression(
                    variable_name,
                    assigned_expression,
                    effective_tainted_variables,
                )
        # Detect JavaScript eval()
        if re.search(r"\beval\s*\(", line):
            finding = create_command_injection_finding(
                file_path=file_path,
                line_number=line_number,
                evidence="JavaScript eval() call detected.",
            )

            findings.append(finding)

        # Detect Node.js child_process command execution
        if re.search(
            r"\bchild_process\s*\.\s*(exec|execSync)\s*\(",
            line,
        ):
            finding = create_command_injection_finding(
                file_path=file_path,
                line_number=line_number,
                evidence=(
                    "Node.js child_process command execution "
                    "API detected."
                ),
            )

            findings.append(finding)

        # Detect JavaScript database execute() calls
        # that appear to construct SQL using string concatenation.
        if re.search(r"\.\s*execute\s*\(", line):

            surrounding_code = "\n".join(
                lines[line_number - 1 : line_number + 4]
            )

            has_sql = re.search(
                r"(?i)\b(select|insert|update|delete)\b",
                surrounding_code,
            )

            has_concatenation = "+" in surrounding_code

            if has_sql and has_concatenation:
                finding = create_sql_injection_finding(
                    file_path=file_path,
                    line_number=line_number,
                    evidence=(
                        "JavaScript database execute() call "
                        "uses SQL string concatenation."
                    ),
                )

                findings.append(finding)
        # Track simple object properties that receive tainted values.
        # Clear previously tracked object-property taint when an
        # object variable is reassigned to a new object.
        object_reassignment_match = re.search(
            r"^\s*([A-Za-z_$][\w$]*)\s*=\s*\{",
            line,
        )

        if object_reassignment_match:
            reassigned_object = object_reassignment_match.group(1)

            # Reassignment to a new object breaks this variable's
            # previous alias relationship.
            previous_group = set(
                object_alias_groups.get(
                    reassigned_object,
                    {reassigned_object},
                )
            )
            remaining_group = previous_group - {reassigned_object}

            for member in remaining_group:
                object_alias_groups[member] = remaining_group

            object_alias_groups[reassigned_object] = {
                reassigned_object
            }

            tainted_object_properties.difference_update(
                {
                    property_reference
                    for property_reference in tainted_object_properties
                    if property_reference.startswith(
                        f"{reassigned_object}."
                    )
                }
            )
        # Copy tainted property paths through object spread.
        object_spread_match = re.search(
            r"^\s*(?:const|let|var)\s+"
            r"([A-Za-z_$][\w$]*)\s*=\s*\{(.*)\}\s*;?\s*$",
            line,
        )

        if object_spread_match:
            copied_object = object_spread_match.group(1)
            object_entries = _split_array_elements(
                object_spread_match.group(2)
            )

            for entry in object_entries:
                spread_match = re.fullmatch(
                    r"\s*\.\.\.\s*([A-Za-z_$][\w$]*)\s*",
                    entry,
                )

                if spread_match:
                    source_object = spread_match.group(1)
                    source_prefix = f"{source_object}."

                    for property_reference in list(
                        tainted_object_properties
                    ):
                        if property_reference.startswith(source_prefix):
                            copied_property = (
                                f"{copied_object}."
                                + property_reference[len(source_prefix):]
                            )

                            tainted_object_properties.add(copied_property)

                    continue

                explicit_property_match = re.match(
                    r"\s*([A-Za-z_$][\w$]*)\s*:",
                    entry,
                )

                if explicit_property_match:
                    property_name = explicit_property_match.group(1)
                    copied_prefix = f"{copied_object}.{property_name}"

                    tainted_object_properties.difference_update(
                        {
                            property_reference
                            for property_reference in tainted_object_properties
                            if property_reference == copied_prefix
                            or property_reference.startswith(
                                copied_prefix + "."
                            )
                        }
                    )
        # Track array aliases as shared groups instead of copying tainted indices.
        array_alias_match = re.search(
            r"^\s*(?:const|let|var)\s+"
            r"([A-Za-z_$][\w$]*)\s*=\s*"
            r"([A-Za-z_$][\w$]*)\s*;?\s*$",
            line,
        )

        if array_alias_match:
            alias_name = array_alias_match.group(1)
            original_name = array_alias_match.group(2)

            if original_name in known_array_names:
                known_array_names.add(alias_name)
                link_array_alias(alias_name, original_name)
        # Track aliases between objects, including aliases created
        # before their properties become tainted.
        object_alias_match = re.search(
            r"^\s*(?:const|let|var)\s+"
            r"([A-Za-z_$][\w$]*)\s*=\s*"
            r"([A-Za-z_$][\w$]*)\s*;?\s*$",
            line,
        )

        if object_alias_match:
            alias_name = object_alias_match.group(1)
            original_name = object_alias_match.group(2)

            alias_group = set(
                object_alias_groups.get(alias_name, {alias_name})
            )
            original_group = set(
                object_alias_groups.get(original_name, {original_name})
            )
            merged_group = alias_group | original_group

            for member in merged_group:
                object_alias_groups[member] = merged_group

            # Synchronize properties already known to be tainted.
            aliased_properties = [
                property_reference
                for property_reference in tainted_object_properties
                if any(
                    property_reference.startswith(f"{member}.")
                    for member in merged_group
                )
            ]

            for property_reference in aliased_properties:
                property_name = property_reference.split(".", 1)[1]

                for member in merged_group:
                    tainted_object_properties.add(
                        f"{member}.{property_name}"
                    )
        # Track reassignment of deeply nested object properties.
        nested_assignment_match = re.search(
            r"^\s*((?:[A-Za-z_$][\w$]*\.){2,}[A-Za-z_$][\w$]*)"
            r"\s*=\s*(.+?)\s*;?\s*$",
            line,
        )

        if nested_assignment_match:
            nested_property_path = nested_assignment_match.group(1)
            nested_assigned_expression = (
                nested_assignment_match.group(2).strip()
            )

            nested_value_is_tainted = (
                nested_assigned_expression in user_controlled_variables
                or nested_assigned_expression in tainted_object_properties
                or bool(
                    re.search(
                        r"\b(?:request|req)\."
                        r"(?:query|body|params)\b|"
                        r"\bwindow\.location\b",
                        nested_assigned_expression,
                    )
                )
            )

            if nested_value_is_tainted:
                tainted_object_properties.add(nested_property_path)
            elif (
                not conditional_line_flags[line_number - 1]
                or line_number - 1 in paired_safe_conditional_lines
            ):
                tainted_object_properties.discard(nested_property_path)
        # Update taint when an existing object property is reassigned.
        property_assignment_match = re.search(
            r"^\s*([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)\s*=\s*(.+?)\s*;?\s*$",
            line,
        )

        if property_assignment_match:
            object_name = property_assignment_match.group(1)
            property_name = property_assignment_match.group(2)
            assigned_expression = property_assignment_match.group(3).strip()
            property_reference = f"{object_name}.{property_name}"

            assigned_variable_match = re.fullmatch(
                r"[A-Za-z_$][\w$]*",
                assigned_expression,
            )

            assigned_property_match = re.fullmatch(
                r"[A-Za-z_$][\w$]*\.[A-Za-z_$][\w$]*",
                assigned_expression,
            )

            assigned_value_is_tainted = (
                assigned_expression in effective_tainted_variables
                or assigned_expression in tainted_object_properties
                or (
                    assigned_variable_match
                    and assigned_expression in effective_tainted_variables
                )
                or (
                    assigned_property_match
                    and assigned_expression in tainted_object_properties
                )
                or bool(
                    re.search(
                        r"\b(?:request|req)\.(?:query|body|params)\b",
                        assigned_expression,
                    )
                )
            )

            object_aliases = object_alias_groups.get(
                object_name,
                {object_name},
            )

            if assigned_value_is_tainted:
                for alias in object_aliases:
                    tainted_object_properties.add(
                        f"{alias}.{property_name}"
                    )
            elif (
                not conditional_line_flags[line_number - 1]
                or line_number - 1 in paired_safe_conditional_lines
            ):
                # Only clear taint for an unconditional safe overwrite.
                for alias in object_aliases:
                    tainted_object_properties.discard(
                        f"{alias}.{property_name}"
                    )


        object_property_match = re.search(
            r"^\s*([A-Za-z_$][\w$]*)\s*:\s*([A-Za-z_$][\w$]*)\s*,?\s*$",
            line,
        )

        if object_property_match:
            property_name = object_property_match.group(1)
            property_value = object_property_match.group(2)

            if property_value in effective_tainted_variables:
                # Find the nearest object declaration above this property.
                for previous_index in range(line_number - 2, -1, -1):
                    previous_line = lines[previous_index]

                    object_match = re.search(
                        r"\b(?:const|let|var)\s+"
                        r"([A-Za-z_$][\w$]*)\s*=\s*\{",
                        previous_line,
                    )

                    if object_match:
                        object_name = object_match.group(1)
                        tainted_object_properties.add(
                            f"{object_name}.{property_name}"
                        )
                        break
        # Propagate taint through object destructuring.
        destructuring_start = re.match(
            r"\s*(?:const|let|var)\s+\{",
            line,
        )

        if destructuring_start:
            declaration = line

            # Collect the remaining lines of a multiline declaration.
            for next_index in range(line_number, len(lines)):
                if re.search(
                    r"\}\s*=\s*[A-Za-z_$][\w$]*\s*;?\s*$",
                    declaration,
                ):
                    break

                declaration += "\n" + lines[next_index]

            object_destructuring_match = re.fullmatch(
                r"\s*(?:const|let|var)\s+"
                r"\{\s*(.*?)\s*\}\s*=\s*"
                r"([A-Za-z_$][\w$]*)\s*;?\s*",
                declaration,
                re.DOTALL,
            )

            if object_destructuring_match:
                destructured_properties = (
                    object_destructuring_match.group(1)
                )
                object_name = object_destructuring_match.group(2)

                _propagate_nested_object_destructuring(
                    destructured_properties,
                    object_name,
                    tainted_object_properties,
                    user_controlled_variables,
                )


        # Detect dangerous JavaScript HTML/document sinks
        # when their input is user-controlled.
        xss_patterns = [
            (
                r"\.innerHTML\s*=\s*([A-Za-z_$][\w$]*(?:\[\s*\d+\s*\]|\.[A-Za-z_$][\w$]*)*)\s*;?",
                "JavaScript innerHTML assignment detected.",
            ),
            (
                r"\.outerHTML\s*=\s*([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*;?",
                "JavaScript outerHTML assignment detected.",
            ),
            (
               r"\.insertAdjacentHTML\s*\(\s*[^,]+,\s*"
               r"([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\)",
               "JavaScript insertAdjacentHTML() call detected.",
            ),
            (
                r"\bdocument\.write\s*\(\s*([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\)",
                "JavaScript document.write() call detected.",
            ),
        ]

        # Include function parameters that are tainted only inside
        # their corresponding function body.
        effective_tainted_variables = set(user_controlled_variables)

        for function_name, function_info in function_definitions.items():
            if (
                function_info["start"]
                < line_number - 1
                <= function_info["end"]
            ):
                effective_tainted_variables.update(
                    tainted_function_parameters.get(
                        function_name,
                        set(),
                    )
                )

        for pattern, evidence in xss_patterns:
            match = re.search(pattern, line)

            if match:
                matched_expression = match.group(1)

                is_tainted = (
                    matched_expression in effective_tainted_variables
                    or matched_expression in tainted_object_properties
                )

                array_index_match = re.fullmatch(
                    r"([A-Za-z_$][\w$]*)\[\s*(\d+)\s*\]",
                    matched_expression,
                )

                if array_index_match:
                    array_name = array_index_match.group(1)
                    array_index = int(array_index_match.group(2))

                    is_tainted = (
                        is_tainted
                        or array_name in effective_tainted_variables
                        or any(
                            (member, array_index) in tainted_array_indices
                            for member in get_array_alias_group(array_name)
                        )
                    )

                if is_tainted:
                    finding = create_xss_finding(
                        file_path=file_path,
                        line_number=line_number,
                        evidence=evidence,
                    )

                    findings.append(finding)

    return findings
