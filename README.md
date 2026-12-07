# SFS

Dieses Projekt wurde im Rahmen eines Hochschulprojekts im Team entwickelt.

---

## Systemanforderungen

Für die Ausführung des Projekts wird **Python 3.10 oder höher** benötigt.

---

## Installation

1. **Vorbereitung**  
   Stellen Sie sicher, dass alle in der Datei `requirements.txt` aufgeführten Abhängigkeiten installiert sind, bevor Sie das Programm installieren.

2. **Automatische Installation**  
   Die Installation erfolgt über das Script `install.py`, welches alle notwendigen Komponenten installiert. In Zeile 98 muss der entsprechende Benutzer angepasst werden. Starten Sie die Installation mit folgendem Befehl in der Kommandozeile:
```bash
   sudo python3 install.py
```


## Verwendung
### Symlink erstellen

Um das Projekt von überall im System ausführen zu können, empfiehlt es sich, einen Symlink für das Hauptskript main.py zu erstellen. Verwenden Sie dazu den folgenden Befehl:
```bash
sudo ln -s /pfad/zum/aktuellen/ordner/main.py /usr/local/bin/srn
```
Nach der Erstellung des Symlinks kann das Projekt durch Eingabe von srn im Terminal gestartet werden.

### Alternative Ausführung

Falls Sie keinen Symlink erstellen möchten, können Sie das Projekt direkt aus dem Verzeichnis ausführen, indem Sie den folgenden Befehl verwenden:

```bash
python3 ./main.py
```

Stellen Sie sicher, dass Sie sich im Projektverzeichnis befinden oder den vollständigen Pfad zu `main.py` angeben.

## Notar-Schlüssel
Im Ordner `Notar_Keys` befindet sich ein Script, mit dem Sie Notar-Schlüssel generieren können.


