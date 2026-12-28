# Fish completion for ReconForge.

complete -c reconforge -n "__fish_use_subcommand" -f -a "version" -d "Print version and build information"
complete -c reconforge -n "__fish_use_subcommand" -f -a "doctor" -d "Check environment, configuration, and optional tools"
complete -c reconforge -n "__fish_use_subcommand" -f -a "config" -d "Inspect and validate configuration"
complete -c reconforge -n "__fish_use_subcommand" -f -a "workspace" -d "Create and manage workspaces"
complete -c reconforge -n "__fish_use_subcommand" -f -a "scan" -d "Run a reconnaissance profile or selected modules"
complete -c reconforge -n "__fish_use_subcommand" -f -a "report" -d "Generate reports and compare scans"

complete -c reconforge -n "__fish_use_subcommand" -s c -l config -r -F -d "Path to a YAML configuration file"
complete -c reconforge -n "__fish_use_subcommand" -s w -l workspace -r -d "Workspace slug"
complete -c reconforge -n "__fish_use_subcommand" -l json -d "Emit machine-readable JSON on stdout"
complete -c reconforge -n "__fish_use_subcommand" -s v -l verbose -d "Enable debug logging"
complete -c reconforge -n "__fish_use_subcommand" -l debug -d "Enable verbose tracebacks"
complete -c reconforge -n "__fish_use_subcommand" -l offline -d "Disable network operations"

complete -c reconforge -n "__fish_seen_subcommand_from config" -f -a "show validate paths"
complete -c reconforge -n "__fish_seen_subcommand_from workspace" -f -a "create list show current use update remove cleanup"
complete -c reconforge -n "__fish_seen_subcommand_from report" -f -a "generate compare"

complete -c reconforge -n "__fish_seen_subcommand_from doctor" -l tools -d "Detect external tools"
complete -c reconforge -n "__fish_seen_subcommand_from doctor" -l no-tools -d "Skip external tool detection"
complete -c reconforge -n "__fish_seen_subcommand_from doctor" -l network -d "Run an opt-in DNS reachability probe"

complete -c reconforge -n "__fish_seen_subcommand_from scan" -s p -l profile -r -F -d "Profile name or path"
complete -c reconforge -n "__fish_seen_subcommand_from scan" -s m -l module -r -d "Module slug"
complete -c reconforge -n "__fish_seen_subcommand_from scan" -l authorized -d "Confirm written authorization"
complete -c reconforge -n "__fish_seen_subcommand_from scan" -l resume -r -d "Resume by scan id"
complete -c reconforge -n "__fish_seen_subcommand_from scan" -l allow-plugin -r -d "Trust an installed plugin for this run"

complete -c reconforge -n "__fish_seen_subcommand_from report" -s f -l format -r -a "json markdown html csv" -d "Output format"
complete -c reconforge -n "__fish_seen_subcommand_from report" -s o -l output -r -F -d "Output path"
