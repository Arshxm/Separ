package io.github.arshxm.separ.cli

import com.github.ajalt.clikt.core.CliktCommand
import com.github.ajalt.clikt.core.main

class SeparCli : CliktCommand(name = "separ") {
    override fun run() {
        echo("Separ APK triage CLI prototype")
    }
}

fun main(args: Array<String>) = SeparCli().main(args)
