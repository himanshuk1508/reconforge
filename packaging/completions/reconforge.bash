# bash completion for reconforge                             -*- shell-script -*-

_reconforge() {
    local cur prev words cword
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"

    local global_opts="-c --config -w --workspace --json -v --verbose --debug --offline --help"
    local commands="version doctor config workspace scan report"

    if [[ ${COMP_CWORD} -eq 1 ]]; then
        COMPREPLY=( $(compgen -W "${commands} ${global_opts}" -- "${cur}") )
        return 0
    fi

    local command="${COMP_WORDS[1]}"
    case "${command}" in
        config)
            if [[ ${COMP_CWORD} -eq 2 ]]; then
                COMPREPLY=( $(compgen -W "show validate paths --help" -- "${cur}") )
            elif [[ "${COMP_WORDS[2]}" == "show" ]]; then
                COMPREPLY=( $(compgen -W "--format -f yaml json --help" -- "${cur}") )
            fi
            ;;
        workspace)
            if [[ ${COMP_CWORD} -eq 2 ]]; then
                COMPREPLY=( $(compgen -W "create list show current use update remove cleanup --help" -- "${cur}") )
            else
                case "${prev}" in
                    --scope|-s)
                        COMPREPLY=( $(compgen -f -- "${cur}") )
                        return 0
                        ;;
                    --older-than-days|--authorization-ref|--slug)
                        return 0
                        ;;
                esac
                COMPREPLY=( $(compgen -W "--scope -s --slug --authorization-ref --use --no-use --older-than-days --confirm --vacuum --json --help" -- "${cur}") )
            fi
            ;;
        scan)
            case "${prev}" in
                --profile|-p|--module|-m|--resume|-c|--config|-w|--workspace)
                    COMPREPLY=( $(compgen -f -- "${cur}") )
                    return 0
                    ;;
                --allow-plugin)
                    return 0
                    ;;
            esac
            COMPREPLY=( $(compgen -W "--profile -p --module -m --authorized --resume --allow-plugin --json --help" -- "${cur}") )
            ;;
        report)
            if [[ ${COMP_CWORD} -eq 2 ]]; then
                COMPREPLY=( $(compgen -W "generate compare --help" -- "${cur}") )
            else
                case "${prev}" in
                    --format|-f)
                        COMPREPLY=( $(compgen -W "json markdown html csv" -- "${cur}") )
                        return 0
                        ;;
                    --output|-o|--baseline|--current|--scan-id)
                        COMPREPLY=( $(compgen -f -- "${cur}") )
                        return 0
                        ;;
                esac
                COMPREPLY=( $(compgen -W "--format -f --output -o --scan-id --max-assets --max-findings --force --baseline --current --help" -- "${cur}") )
            fi
            ;;
        doctor)
            COMPREPLY=( $(compgen -W "--tools --no-tools --network --json --help" -- "${cur}") )
            ;;
        *)
            COMPREPLY=( $(compgen -W "--help" -- "${cur}") )
            ;;
    esac
}

complete -F _reconforge reconforge

# ex: filetype=sh
