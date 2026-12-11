# Compilation du mémoire : make (PDF), make clean (fichiers intermédiaires), make distclean (+ PDF)
MAIN = rapport_academique

all: $(MAIN).pdf

$(MAIN).pdf: FORCE
	latexmk -pdf -interaction=nonstopmode -halt-on-error $(MAIN).tex

clean:
	latexmk -c $(MAIN).tex
	rm -f $(MAIN).bbl $(MAIN).run.xml *-SAVE-ERROR

distclean: clean
	rm -f $(MAIN).pdf

FORCE:
.PHONY: all clean distclean FORCE
