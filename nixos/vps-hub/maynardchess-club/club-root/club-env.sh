# Source before building the club copy as djbclark: build tools, Boost and instamp.
# Boost headers/libs come from the world-readable esekla build-tools store path.
export PATH="/home/djbclark/src/maynardchess-imap2blog/bin:/nix/store/2r77cd76xglf1v5fpbqx6ys2z514nm58-esekla-build-tools/bin:$PATH"
export CPATH="/nix/store/2r77cd76xglf1v5fpbqx6ys2z514nm58-esekla-build-tools/include${CPATH:+:$CPATH}"
export LIBRARY_PATH="/nix/store/2r77cd76xglf1v5fpbqx6ys2z514nm58-esekla-build-tools/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
