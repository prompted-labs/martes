def run(name):
    counter("not_registered_count").add()
    m3_counter(name).add()
