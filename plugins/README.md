# Local plugins

Put your NetSentry plugins here: one `<name>.py` file, or one `<name>/`
package folder, per plugin. Everything in this folder except this README
is ignored by git and by Docker builds, so local plugins are never
committed or baked into an image.

Nothing here runs until it is listed in `plugins.load` in `config.yaml`
and `plugins.enabled` is `true`. Plugins are trusted code that runs with
NetSentry's privileges: read [docs/plugins.md](../docs/plugins.md) first.

    python main.py --new-plugin my_plugin    # create a skeleton here
    python main.py --check-plugins           # load and test the configured plugins
