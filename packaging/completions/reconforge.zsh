#compdef reconforge

_reconforge() {
    local -a commands
    commands=(
        'version:Print version and build information'
        'doctor:Check environment, configuration, and optional tools'
        'config:Inspect and validate configuration'
        'workspace:Create and manage workspaces'
        'scan:Run a reconnaissance profile or selected modules'
        'report:Generate reports and compare scans'
    )

    _arguments -C \
        '(-c --config)'{-c,--config}'[Path to a YAML configuration file]:file:_files' \
        '(-w --workspace)'{-w,--workspace}'[Workspace slug]:workspace:' \
        '--json[Emit machine-readable JSON on stdout]' \
        '(-v --verbose)'{-v,--verbose}'[Enable debug logging]' \
        '--debug[Enable verbose tracebacks]' \
        '--offline[Disable network operations]' \
        '1:command:->command' \
        '*::arg:->args'

    case "$state" in
        command)
            _describe 'command' commands
            ;;
        args)
            case "$words[1]" in
                config)
                    _arguments '1:subcommand:(show validate paths)'
                    ;;
                workspace)
                    _arguments '1:subcommand:(create list show current use update remove cleanup)' \
                        '*:option:'
                    ;;
                scan)
                    _arguments \
                        '1:target:' \
                        '(-p --profile)'{-p,--profile}'[Profile name or path]:file:_files' \
                        '(-m --module)'{-m,--module}'[Module slug]:slug:' \
                        '--authorized[Confirm written authorization]' \
                        '--resume[Resume by scan id]:scan id:' \
                        '*--allow-plugin[Trust an installed plugin for this run]:plugin:'
                    ;;
                report)
                    _arguments '1:subcommand:(generate compare)' \
                        '(-f --format)'{-f,--format}'[Output format]:format:(json markdown html csv)' \
                        '(-o --output)'{-o,--output}'[Output path]:file:_files'
                    ;;
                doctor)
                    _arguments '--tools[Detect external tools]' '--no-tools[Skip external tools]' \
                        '--network[Run an external DNS reachability probe]'
                    ;;
            esac
            ;;
    esac
}

_reconforge "$@"
